let payload = #{
    event: event.kind,
    service: event.service,
    peer: event.peer,
    src_ip: event.src_ip,
    username: event.username,
    detail: event.detail,
    host: event.host,
    timestamp: event.timestamp
};

post_json("https://collector.example.net/owl", payload);