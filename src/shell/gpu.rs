use crate::persona::SeedRng;
use ring::digest::{SHA256, digest};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpuProfile {
    pub name: &'static str,
    pub memory_mib: u32,
    pub power_limit_w: u16,
    pub driver_version: &'static str,
    pub cuda_version: &'static str,
    pub pci_device_id: &'static str,
    pub vbios_version: &'static str,
}

const PROFILES: [GpuProfile; 6] = [
    GpuProfile {
        name: "NVIDIA GeForce RTX 4090",
        memory_mib: 24_564,
        power_limit_w: 450,
        driver_version: "550.90.07",
        cuda_version: "12.4",
        pci_device_id: "2684",
        vbios_version: "95.02.3c.40.80",
    },
    GpuProfile {
        name: "NVIDIA GeForce RTX 3090",
        memory_mib: 24_576,
        power_limit_w: 350,
        driver_version: "535.129.03",
        cuda_version: "12.2",
        pci_device_id: "2204",
        vbios_version: "94.02.71.00.a8",
    },
    GpuProfile {
        name: "NVIDIA A100 80GB PCIe",
        memory_mib: 81_920,
        power_limit_w: 300,
        driver_version: "550.90.07",
        cuda_version: "12.4",
        pci_device_id: "20b0",
        vbios_version: "92.00.5e.00.02",
    },
    GpuProfile {
        name: "NVIDIA H100 PCIe",
        memory_mib: 81_559,
        power_limit_w: 350,
        driver_version: "550.90.07",
        cuda_version: "12.4",
        pci_device_id: "2331",
        vbios_version: "96.00.5d.00.01",
    },
    GpuProfile {
        name: "NVIDIA L40S",
        memory_mib: 46_068,
        power_limit_w: 350,
        driver_version: "550.90.07",
        cuda_version: "12.4",
        pci_device_id: "26b9",
        vbios_version: "95.02.5a.00.02",
    },
    GpuProfile {
        name: "NVIDIA RTX A6000",
        memory_mib: 49_140,
        power_limit_w: 300,
        driver_version: "535.129.03",
        cuda_version: "12.2",
        pci_device_id: "2230",
        vbios_version: "94.02.5e.00.01",
    },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeGpu {
    pub profile: GpuProfile,
    pub count: u8,
    pub uuids: Vec<String>,
    pub bus_ids: Vec<String>,
}

impl FakeGpu {
    pub fn from_seed(model: Option<&str>, count: u8, seed: &[u8]) -> Result<Self, String> {
        if !(1..=8).contains(&count) {
            return Err("GPU count must be between 1 and 8".into());
        }
        let seed_hash = digest(&SHA256, seed);
        let mut rng = SeedRng::new(seed_hash.as_ref());
        let profile = if let Some(model) = model {
            profile_by_name(model).ok_or_else(|| format!("unsupported GPU model '{model}'"))?
        } else {
            let index = usize::try_from(rng.next() % u64::try_from(PROFILES.len()).unwrap_or(1))
                .unwrap_or(0);
            PROFILES[index]
        };
        let mut uuids = Vec::with_capacity(usize::from(count));
        let mut bus_ids = Vec::with_capacity(usize::from(count));
        for index in 0..count {
            let mut uuid_seed = seed_hash.as_ref().to_vec();
            uuid_seed.extend_from_slice(&[index]);
            let uuid_hash = digest(&SHA256, &uuid_seed);
            let bytes = uuid_hash.as_ref();
            let hex = hex_bytes(&bytes[..16]);
            uuids.push(format!(
                "GPU-{}-{}-{}-{}-{}",
                &hex[0..8],
                &hex[8..12],
                &hex[12..16],
                &hex[16..20],
                &hex[20..32]
            ));
            let bus = u16::from(index) + 1;
            bus_ids.push(format!("00000000:{bus:02x}:00.0"));
        }
        Ok(Self {
            profile,
            count,
            uuids,
            bus_ids,
        })
    }

    pub fn nvidia_smi(&self, args: &[String]) -> String {
        if args.iter().any(|arg| arg == "-L" || arg == "--list-gpus") {
            return self
                .uuids
                .iter()
                .enumerate()
                .map(|(index, uuid)| format!("GPU {index}: {} (UUID: {uuid})\n", self.profile.name))
                .collect();
        }
        if args.iter().any(|arg| arg == "-q" || arg == "--query") {
            return self.query_details();
        }
        if let Some(fields) = query_fields(args) {
            let no_header = args.iter().any(|arg| {
                arg.contains("noheader")
                    || arg.contains("no-header")
                    || arg == "--format=csv,noheader"
            });
            let no_units = args.iter().any(|arg| arg.contains("nounits"));
            let mut output = String::new();
            if !no_header {
                output.push_str(&fields.join(", "));
                output.push('\n');
            }
            for index in 0..self.count {
                let values = fields
                    .iter()
                    .map(|field| self.query_value(field, index, no_units))
                    .collect::<Vec<_>>();
                output.push_str(&values.join(", "));
                output.push('\n');
            }
            return output;
        }
        self.summary()
    }

    pub fn lspci(&self) -> String {
        self.bus_ids
            .iter()
            .map(|bus| {
                let bus = bus
                    .split_once(':')
                    .map_or(bus.as_str(), |(_, address)| address);
                format!(
                    "0000:{bus} VGA compatible controller: NVIDIA Corporation {} (rev a1)\n",
                    self.profile
                        .name
                        .strip_prefix("NVIDIA ")
                        .unwrap_or(self.profile.name)
                )
            })
            .collect()
    }

    pub fn nvcc_version(&self) -> String {
        // The build lines of the toolkit releases the profiles name.
        let (copyright, built, patch, build) = match self.profile.cuda_version {
            "12.2" => ("2023", "Tue_Aug_15_22:02:13_PDT_2023", "140", "33191640"),
            _ => ("2024", "Thu_Mar_28_02:18:24_PDT_2024", "131", "34097967"),
        };
        let version = self.profile.cuda_version;
        format!(
            "nvcc: NVIDIA (R) Cuda compiler driver\nCopyright (c) 2005-{copyright} NVIDIA Corporation\nBuilt on {built}\nCuda compilation tools, release {version}, V{version}.{patch}\nBuild cuda_{version}.r{version}/compiler.{build}_0\n"
        )
    }

    /// The brand `nvidia-smi -q` reports for this model.
    fn brand(&self) -> &'static str {
        let name = self.profile.name;
        if name.contains("GeForce") {
            "GeForce"
        } else if name.contains("RTX") {
            "NVIDIA RTX"
        } else {
            "NVIDIA"
        }
    }

    pub fn proc_version(&self) -> String {
        format!(
            "NVRM version: NVIDIA UNIX x86_64 Kernel Module  {}  {}  (buildd@lcy02-amd64-{})\nGCC version:  gcc version 13.2.0 (Ubuntu 13.2.0-23ubuntu4)\n",
            self.profile.driver_version,
            "Wed Jun 12 18:20:54 UTC 2024",
            self.profile.driver_version
        )
    }

    pub fn information(&self, index: usize) -> String {
        let bus = self
            .bus_ids
            .get(index)
            .map_or("00000000:01:00.0", String::as_str);
        let uuid = self.uuids.get(index).map_or("GPU-unknown", String::as_str);
        format!(
            "Model:           {}\nIRQ:             145\nGPU UUID:        {}\nVideo BIOS:      {}\nBus Type:        PCIe\nDMA Size:        47 bits\nBus Location:    {}\nDevice Id:       0x{}\nGPU Firmware:    570.00.00.00.01\n",
            self.profile.name, uuid, self.profile.vbios_version, bus, self.profile.pci_device_id
        )
    }

    fn summary(&self) -> String {
        let mut output = format!(
            "+-----------------------------------------------------------------------------+\n| NVIDIA-SMI {}                 Driver Version: {}      CUDA Version: {}     |\n|-------------------------------+----------------------+----------------------+\n| GPU  Name        Persistence-M| Bus-Id        Disp.A | Volatile Uncorr. ECC |\n| Fan  Temp  Perf  Pwr:Usage/Cap |         Memory-Usage | GPU-Util  Compute M. |\n|                               |                      |               MIG M. |\n|===============================+======================+======================|\n",
            self.profile.driver_version, self.profile.driver_version, self.profile.cuda_version
        );
        for (index, bus) in self.bus_ids.iter().enumerate() {
            output.push_str(&format!(
                "| {:>3}  {:<20} Off | {} Off |                  N/A |\n|  0%   34C    P8    32W / {:>3}W |      0MiB / {:>5}MiB |      0%      Default |\n|                               |                      |                  N/A |\n|===============================+======================+======================|\n",
                index,
                self.profile.name.strip_prefix("NVIDIA ").unwrap_or(self.profile.name),
                bus,
                self.profile.power_limit_w,
                self.profile.memory_mib
            ));
        }
        output.push_str(
            "+-----------------------------------------------------------------------------+\n",
        );
        output
    }

    fn query_details(&self) -> String {
        let mut output = String::new();
        for index in 0..self.count {
            let index = usize::from(index);
            output.push_str(&format!(
                "GPU {index}:\n    Product Name                    : {}\n    Product Brand                   : {}\n    Display Mode                    : Disabled\n    Persistence Mode                : Disabled\n    UUID                            : {}\n    PCI Bus                         : {}\n    VBIOS Version                   : {}\n    FB Memory Usage\n        Total                       : {} MiB\n        Used                        : 0 MiB\n        Free                        : {} MiB\n    GPU Current Temp                : 34 C\n    Power Readings\n        Power Limit                 : {}.00 W\n\n",
                self.profile.name,
                self.brand(),
                self.uuids[index],
                self.bus_ids[index],
                self.profile.vbios_version,
                self.profile.memory_mib,
                self.profile.memory_mib,
                self.profile.power_limit_w
            ));
        }
        output
    }

    fn query_value(&self, field: &str, index: u8, no_units: bool) -> String {
        let unit = |value: u32, suffix: &str| {
            if no_units {
                value.to_string()
            } else {
                format!("{value} {suffix}")
            }
        };
        match field.trim() {
            "name" => self.profile.name.to_string(),
            "uuid" => self.uuids[usize::from(index)].clone(),
            "pci.bus_id" => self.bus_ids[usize::from(index)].clone(),
            "driver_version" => self.profile.driver_version.to_string(),
            "vbios_version" => self.profile.vbios_version.to_string(),
            "memory.total" => unit(self.profile.memory_mib, "MiB"),
            "memory.free" => unit(self.profile.memory_mib, "MiB"),
            "memory.used" => unit(0, "MiB"),
            "utilization.gpu" => unit(0, "%"),
            "power.limit" => unit(u32::from(self.profile.power_limit_w), "W"),
            "temperature.gpu" => unit(34, "C"),
            _ => "N/A".to_string(),
        }
    }
}

pub fn profile_by_name(name: &str) -> Option<GpuProfile> {
    let normalized = normalize_model(name);
    PROFILES.iter().copied().find(|profile| {
        let canonical = normalize_model(profile.name);
        let short = canonical
            .strip_prefix("nvidia")
            .unwrap_or(canonical.as_str());
        let short = short.strip_prefix("geforce").unwrap_or(short);
        normalized == canonical
            || normalized == short
            || (short.starts_with("rtx") && normalized == short)
            || match short {
                "a10080gbpcie" => normalized == "a10080gb" || normalized == "a100",
                "h100pcie" => normalized == "h100",
                _ => false,
            }
    })
}

pub fn is_supported_model(name: &str) -> bool {
    profile_by_name(name).is_some()
}

pub fn supported_models() -> Vec<&'static str> {
    vec![
        "RTX 4090",
        "RTX 3090",
        "A100 80GB",
        "H100 PCIe",
        "L40S",
        "RTX A6000",
    ]
}

fn normalize_model(name: &str) -> String {
    name.to_ascii_lowercase()
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .collect()
}

fn query_fields(args: &[String]) -> Option<Vec<String>> {
    for (index, arg) in args.iter().enumerate() {
        if let Some(fields) = arg.strip_prefix("--query-gpu=") {
            return Some(parse_fields(fields));
        }
        if arg == "--query-gpu" {
            return args.get(index + 1).map(|fields| parse_fields(fields));
        }
    }
    None
}

fn parse_fields(fields: &str) -> Vec<String> {
    fields
        .split(',')
        .map(str::trim)
        .map(str::to_string)
        .collect()
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(char::from(HEX[usize::from(byte >> 4)]));
        result.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    result
}

static GPU: std::sync::OnceLock<Option<FakeGpu>> = std::sync::OnceLock::new();

pub fn install(gpu: Option<FakeGpu>) -> bool {
    GPU.set(gpu).is_ok()
}

pub fn get() -> Option<&'static FakeGpu> {
    GPU.get().and_then(Option::as_ref)
}

#[cfg(test)]
mod tests {
    use super::{FakeGpu, profile_by_name};

    #[test]
    fn model_lookup_is_case_insensitive_and_accepts_short_names() {
        assert_eq!(
            profile_by_name("rtx 4090"),
            profile_by_name("NVIDIA GeForce RTX 4090")
        );
        assert_eq!(
            profile_by_name("a100 80gb").map(|profile| profile.memory_mib),
            Some(81_920)
        );
        assert!(profile_by_name("unknown GPU").is_none());
    }

    #[test]
    fn nvidia_smi_renders_summary_listing_and_query_rows() {
        let gpu = FakeGpu::from_seed(Some("RTX 4090"), 2, b"deployment seed").unwrap();
        let summary = gpu.nvidia_smi(&[]);
        assert!(summary.contains("NVIDIA-SMI 550.90.07"));
        assert!(summary.contains("GeForce RTX 4090"));
        assert_eq!(summary.matches("Memory-Usage").count(), 1);
        assert_eq!(summary.matches("MiB |").count(), 2);

        let list = gpu.nvidia_smi(&["-L".into()]);
        assert!(list.contains(&gpu.uuids[0]));
        assert!(list.contains(&gpu.uuids[1]));
        assert!(
            gpu.lspci()
                .contains("0000:01:00.0 VGA compatible controller")
        );

        let query = gpu.nvidia_smi(&[
            "--query-gpu=name,memory.total,uuid".into(),
            "--format=csv,noheader".into(),
        ]);
        assert_eq!(query.lines().count(), 2);
        assert!(query.contains("GeForce RTX 4090, 24564 MiB,"));
    }

    #[test]
    fn model_selection_and_device_ids_are_seeded() {
        let a = FakeGpu::from_seed(None, 2, b"same seed").unwrap();
        let b = FakeGpu::from_seed(None, 2, b"same seed").unwrap();
        assert_eq!(a, b);
        assert_ne!(a.uuids[0], a.uuids[1]);
    }
}
