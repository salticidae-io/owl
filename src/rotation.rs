use crate::config::RotationConfig;
use crate::persona::{self, Persona};
use rand::RngExt;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::{sleep, sleep_until};

static ACTIVITY: OnceLock<Mutex<HashMap<u16, Instant>>> = OnceLock::new();

pub(crate) struct Rotation {
    config: RotationConfig,
    offline_slots: AtomicUsize,
}

impl Rotation {
    pub(crate) fn new(config: RotationConfig) -> Self {
        Self {
            config,
            offline_slots: AtomicUsize::new(0),
        }
    }

    fn rotates(&self, name: &str) -> bool {
        self.config
            .only
            .as_ref()
            .is_none_or(|names| names.iter().any(|candidate| candidate == name))
    }

    fn reserve(self: &Arc<Self>) -> Option<OfflineSlot> {
        self.offline_slots
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < self.config.max_offline).then_some(current + 1)
            })
            .ok()
            .map(|_| OfflineSlot(Arc::clone(self)))
    }

    fn offline_duration(&self) -> Duration {
        let min_ms = u64::try_from(self.config.offline_min.as_millis())
            .expect("validated rotation minimum fits in milliseconds");
        let max_ms = u64::try_from(self.config.offline_max.as_millis())
            .expect("validated rotation maximum fits in milliseconds");
        Duration::from_millis(rand::rng().random_range(min_ms..=max_ms))
    }

    fn idle_jitter(&self) -> Duration {
        let max_ms = u64::try_from(self.config.idle.as_millis() / 2).unwrap_or(u64::MAX);
        Duration::from_millis(rand::rng().random_range(0..=max_ms))
    }
}

pub(crate) fn ensure_rebindable(
    rotation: Option<&Rotation>,
    will_drop_privileges: bool,
    listeners: &[(&str, Option<SocketAddr>)],
) -> io::Result<()> {
    let Some(rotation) = rotation.filter(|_| will_drop_privileges) else {
        return Ok(());
    };

    for (name, address) in listeners {
        if rotation.rotates(name)
            && let Some(address) = address
            && address.port() < 1024
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "service rotation cannot rebind {name} on privileged port {}; use --keep-root or run as a non-root account with CAP_NET_BIND_SERVICE",
                    address.port()
                ),
            ));
        }
    }
    Ok(())
}

struct OfflineSlot(Arc<Rotation>);

impl Drop for OfflineSlot {
    fn drop(&mut self) {
        self.0.offline_slots.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) fn note_accept(stream: &TcpStream) {
    if let Ok(address) = stream.local_addr() {
        let mut activity = activity_map()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        activity.insert(address.port(), Instant::now());
    }
}

fn activity_map() -> &'static Mutex<HashMap<u16, Instant>> {
    ACTIVITY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn last_activity(port: u16) -> Instant {
    let now = Instant::now();
    let mut activity = activity_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *activity.entry(port).or_insert(now)
}

fn mark_activity(port: u16) {
    let mut activity = activity_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    activity.insert(port, Instant::now());
}

pub(crate) async fn serve<F, Fut>(
    name: &'static str,
    listener: TcpListener,
    rotation: Option<Arc<Rotation>>,
    mut run_service: F,
) -> io::Result<()>
where
    F: FnMut(TcpListener) -> Fut,
    Fut: Future<Output = io::Result<()>>,
{
    let Some(rotation) = rotation.filter(|rotation| rotation.rotates(name)) else {
        return run_service(listener).await;
    };

    let address = listener.local_addr()?;
    let port = address.port();
    mark_activity(port);
    let mut bound_listener = listener.into_std()?;
    let mut current_persona = None;

    loop {
        let idle_deadline = last_activity(port).checked_add(rotation.config.idle);
        let Some(idle_deadline) = idle_deadline else {
            return persona::scope(current_persona.clone(), async {
                run_service(clone_listener(&bound_listener)?).await
            })
            .await;
        };

        let slot = {
            let service = persona::scope(current_persona.clone(), async {
                run_service(clone_listener(&bound_listener)?).await
            });
            tokio::pin!(service);
            tokio::select! {
                result = &mut service => return result,
                () = sleep_until(idle_deadline.into()) => {}
            }

            if last_activity(port).elapsed() < rotation.config.idle {
                continue;
            }

            let jitter = rotation.idle_jitter();
            tokio::select! {
                result = &mut service => return result,
                () = sleep(jitter) => {}
            }

            if last_activity(port).elapsed() >= rotation.config.idle {
                rotation.reserve()
            } else {
                None
            }
        };

        let Some(slot) = slot else {
            let service = persona::scope(current_persona.clone(), async {
                run_service(clone_listener(&bound_listener)?).await
            });
            tokio::pin!(service);
            tokio::select! {
                result = &mut service => return result,
                () = sleep(Duration::from_secs(1)) => continue,
            }
        };

        let offline_for = rotation.offline_duration();
        log::info!("rotating {name} at {address} offline for {offline_for:?}");
        drop(bound_listener);
        sleep(offline_for).await;

        loop {
            match bind_listener(address) {
                Ok(listener) => {
                    bound_listener = listener.into_std()?;
                    mark_activity(port);
                    current_persona = rotation.config.personas.then(|| {
                        let previous = current_persona.clone().unwrap_or_else(persona::get);
                        let mut next = Persona::random_for_kind(previous.kind);
                        while next == *previous {
                            next = Persona::random_for_kind(previous.kind);
                        }
                        Arc::new(next)
                    });
                    if let Some(persona) = &current_persona {
                        log::info!(
                            "{name} at {address} is back online with persona {} {}, kernel={}",
                            persona.os_name,
                            persona.os_version_id,
                            persona.kernel
                        );
                    } else {
                        log::info!("{name} at {address} is back online");
                    }
                    drop(slot);
                    break;
                }
                Err(error) => {
                    log::warn!(
                        "could not rebind {name} at {address}: {error}; retrying in 60 seconds"
                    );
                    sleep(Duration::from_secs(60)).await;
                }
            }
        }
    }
}

fn clone_listener(listener: &StdTcpListener) -> io::Result<TcpListener> {
    let listener = listener.try_clone()?;
    listener.set_nonblocking(true)?;
    TcpListener::from_std(listener)
}

fn bind_listener(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    socket.listen(1024)
}

#[cfg(test)]
mod tests {
    use super::{Rotation, bind_listener, ensure_rebindable, note_accept, serve};
    use crate::config::RotationConfig;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{sleep, timeout};

    fn config(idle: Duration, offline: Duration, max_offline: usize) -> RotationConfig {
        RotationConfig {
            idle,
            offline_min: offline,
            offline_max: offline,
            max_offline,
            only: None,
            personas: false,
        }
    }

    async fn wait_until_offline(rotation: &Rotation) {
        timeout(Duration::from_secs(2), async {
            while rotation
                .offline_slots
                .load(std::sync::atomic::Ordering::Acquire)
                == 0
            {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("service should go offline");
    }

    #[tokio::test]
    async fn pause_releases_port_and_resume_rebinds_it() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);

        let listener = bind_listener(address).unwrap();
        assert!(TcpStream::connect(address).await.is_ok());
        drop(listener);
        assert!(TcpStream::connect(address).await.is_err());

        let listener = bind_listener(address).unwrap();
        let connect = TcpStream::connect(address);
        let (stream, _) = tokio::join!(connect, listener.accept());
        assert!(stream.is_ok());
    }

    #[tokio::test]
    async fn idle_service_goes_offline_then_returns() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let rotation = Arc::new(Rotation::new(config(
            Duration::from_millis(60),
            Duration::from_millis(150),
            1,
        )));
        let service_rotation = Arc::clone(&rotation);
        let task = tokio::spawn(async move {
            serve(
                "test",
                listener,
                Some(service_rotation),
                |listener| async move {
                    loop {
                        let (stream, _) = listener.accept().await?;
                        note_accept(&stream);
                        drop(stream);
                    }
                },
            )
            .await
        });

        wait_until_offline(&rotation).await;
        assert!(TcpStream::connect(address).await.is_err());
        timeout(Duration::from_secs(2), async {
            while rotation
                .offline_slots
                .load(std::sync::atomic::Ordering::Acquire)
                != 0
            {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("service should return online");
        assert!(TcpStream::connect(address).await.is_ok());

        task.abort();
    }

    #[tokio::test]
    async fn rotation_changes_the_persona_after_the_service_returns() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
        let mut rotation_config = config(Duration::from_millis(60), Duration::from_millis(150), 1);
        rotation_config.personas = true;
        let rotation = Arc::new(Rotation::new(rotation_config));
        let service_rotation = Arc::clone(&rotation);
        let task = tokio::spawn(async move {
            serve("test", listener, Some(service_rotation), move |listener| {
                let started = started.clone();
                let persona = crate::persona::get();
                async move {
                    let _ = started.send(persona);
                    loop {
                        let (stream, _) = listener.accept().await?;
                        note_accept(&stream);
                        drop(stream);
                    }
                }
            })
            .await
        });

        let initial = timeout(Duration::from_secs(1), starts.recv())
            .await
            .expect("initial service should start")
            .expect("initial persona should be reported");
        let rotated = timeout(Duration::from_secs(2), starts.recv())
            .await
            .expect("service should return online")
            .expect("rotated persona should be reported");
        assert_ne!(initial, rotated);

        task.abort();
    }

    #[tokio::test]
    async fn accepted_connection_resets_the_idle_period() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let rotation = Arc::new(Rotation::new(config(
            Duration::from_millis(100),
            Duration::from_millis(200),
            1,
        )));
        let accepted = Arc::new(tokio::sync::Notify::new());
        let service_rotation = Arc::clone(&rotation);
        let service_accepted = Arc::clone(&accepted);
        let task = tokio::spawn(async move {
            serve("test", listener, Some(service_rotation), move |listener| {
                let accepted = Arc::clone(&service_accepted);
                async move {
                    loop {
                        let (stream, _) = listener.accept().await?;
                        note_accept(&stream);
                        accepted.notify_one();
                        drop(stream);
                    }
                }
            })
            .await
        });

        sleep(Duration::from_millis(70)).await;
        let notification = accepted.notified();
        let client = TcpStream::connect(address).await.unwrap();
        timeout(Duration::from_secs(1), notification)
            .await
            .expect("server should accept the activity probe");
        drop(client);
        sleep(Duration::from_millis(60)).await;
        assert_eq!(
            rotation
                .offline_slots
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );

        wait_until_offline(&rotation).await;
        task.abort();
    }

    #[tokio::test]
    async fn wrapper_respects_the_maximum_number_of_offline_services() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_address = first.local_addr().unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second_address = second.local_addr().unwrap();
        let rotation = Arc::new(Rotation::new(config(
            Duration::from_millis(60),
            Duration::from_millis(200),
            1,
        )));

        let first_rotation = Arc::clone(&rotation);
        let first_task = tokio::spawn(async move {
            serve("test", first, Some(first_rotation), |listener| async move {
                loop {
                    let (stream, _) = listener.accept().await?;
                    note_accept(&stream);
                    drop(stream);
                }
            })
            .await
        });
        let second_rotation = Arc::clone(&rotation);
        let second_task = tokio::spawn(async move {
            serve(
                "test",
                second,
                Some(second_rotation),
                |listener| async move {
                    loop {
                        let (stream, _) = listener.accept().await?;
                        note_accept(&stream);
                        drop(stream);
                    }
                },
            )
            .await
        });

        wait_until_offline(&rotation).await;
        let (first_connection, second_connection) = tokio::join!(
            TcpStream::connect(first_address),
            TcpStream::connect(second_address),
        );
        assert_ne!(first_connection.is_err(), second_connection.is_err());

        first_task.abort();
        second_task.abort();
    }

    #[test]
    fn privileged_ports_are_rejected_when_privileges_will_be_dropped() {
        let rotation = Rotation::new(config(Duration::from_secs(60), Duration::from_secs(60), 1));
        let listener = [("telnet", Some("127.0.0.1:23".parse().unwrap()))];
        assert!(ensure_rebindable(Some(&rotation), true, &listener).is_err());
        assert!(ensure_rebindable(Some(&rotation), false, &listener).is_ok());

        let limited = Rotation::new(RotationConfig {
            only: Some(vec!["http".to_string()]),
            ..config(Duration::from_secs(60), Duration::from_secs(60), 1)
        });
        assert!(ensure_rebindable(Some(&limited), true, &listener).is_ok());
    }

    #[test]
    fn offline_slot_limit_is_enforced() {
        let rotation = Arc::new(Rotation::new(config(
            Duration::from_secs(60),
            Duration::from_secs(60),
            1,
        )));
        let first = rotation.reserve();
        assert!(first.is_some());
        assert!(rotation.reserve().is_none());
        drop(first);
        assert!(rotation.reserve().is_some());
    }
}
