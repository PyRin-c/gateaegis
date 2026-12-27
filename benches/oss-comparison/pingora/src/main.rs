use std::{env, net::SocketAddr};

use async_trait::async_trait;
use pingora_core::{Result, server::Server, upstreams::peer::HttpPeer};
use pingora_proxy::{ProxyHttp, Session, http_proxy_service};

struct ReverseProxy(SocketAddr);

#[async_trait]
impl ProxyHttp for ReverseProxy {
    type CTX = ();

    fn new_ctx(&self) {}

    async fn upstream_peer(&self, _session: &mut Session, _ctx: &mut ()) -> Result<Box<HttpPeer>> {
        Ok(Box::new(HttpPeer::new(self.0, false, String::new())))
    }
}

fn main() {
    let origin = env::var("BENCH_ORIGIN")
        .expect("BENCH_ORIGIN must be set")
        .parse()
        .expect("BENCH_ORIGIN must be an IP address and port");

    let mut server = Server::new(None).expect("load Pingora configuration");
    {
        let config = std::sync::Arc::get_mut(&mut server.configuration)
            .expect("configuration must be uniquely owned before bootstrap");
        config.threads = 1;
    }
    server.bootstrap();
    let mut service = http_proxy_service(&server.configuration, ReverseProxy(origin));
    service.add_tcp("0.0.0.0:8080");
    server.add_service(service);
    server.run_forever();
}
