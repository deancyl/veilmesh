use std::net::SocketAddr;

use clap::Parser;
use core_nat::DualPortReflector;
use core_stealthtls::StealthServerConfig;
use rand::rngs::OsRng;
use rendezvous_server::{run_server, RendezvousConfig};
use tokio::net::TcpListener;
use tracing::info;
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Parser, Debug)]
#[command(name = "rendezvous-server", about = "VeilMesh StealthTLS Rendezvous Node")]
struct Args {
    /// Listen address (TCP:443 in production).
    #[arg(long, default_value = "0.0.0.0:443")]
    listen: SocketAddr,

    /// Real target website address for transparent active-probe fallback.
    #[arg(long)]
    fallback: SocketAddr,

    /// 32-byte X25519 server private key in hex (if omitted, generates ephemeral key and prints pubkey).
    #[arg(long)]
    server_key: Option<String>,

    /// 8-byte short_id in hex (16 hex chars).
    #[arg(long, default_value = "766d73686f727431")]
    short_id: String,

    /// Optional comma-separated dual UDP reflector ports (e.g. `3478,3479`).
    #[arg(long)]
    reflector_ports: Option<String>,

    /// Allow relaying domestic Mesh data (default false: hole-punch signaling & mailbox only).
    #[arg(long, default_value_t = false)]
    allow_mesh_relay: bool,

    /// Enable optional split-outbound proxy envelope handling (default false).
    #[arg(long, default_value_t = false)]
    enable_split_outbound: bool,
}

fn parse_reflector_ports(raw: &str) -> Result<(u16, u16), Box<dyn std::error::Error>> {
    let mut parts = raw.split(',').map(str::trim);
    let p1 = parts
        .next()
        .ok_or("reflector-ports must be P1,P2")?
        .parse::<u16>()?;
    let p2 = parts
        .next()
        .ok_or("reflector-ports must be P1,P2")?
        .parse::<u16>()?;
    if parts.next().is_some() {
        return Err("reflector-ports must contain exactly two comma-separated ports".into());
    }
    Ok((p1, p2))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(env_filter).init();

    let args = Args::parse();

    let server_secret: [u8; 32] = if let Some(hex_key) = args.server_key {
        hex::decode(hex_key)?
            .try_into()
            .map_err(|_| "server_key must be 32 bytes (64 hex chars)")?
    } else {
        let sk = StaticSecret::random_from_rng(OsRng);
        let pk = PublicKey::from(&sk);
        info!(server_pub = %hex::encode(pk.to_bytes()), "generated ephemeral server X25519 keypair");
        sk.to_bytes()
    };

    let short_id: [u8; 8] = hex::decode(&args.short_id)?
        .try_into()
        .map_err(|_| "short_id must be 8 bytes (16 hex chars)")?;

    let _reflector = if let Some(ref raw_ports) = args.reflector_ports {
        let (p1, p2) = parse_reflector_ports(raw_ports)?;
        let addr1 = SocketAddr::from(([0, 0, 0, 0], p1));
        let addr2 = SocketAddr::from(([0, 0, 0, 0], p2));
        let reflector = DualPortReflector::bind(addr1, addr2).await?;
        let _tasks = reflector.spawn_serve();
        info!(
            primary = %reflector.primary_addr(),
            secondary = %reflector.secondary_addr(),
            "dual-port UDP reflector started"
        );
        Some(reflector)
    } else {
        None
    };

    let stealth = StealthServerConfig::new(server_secret, short_id, args.fallback);
    let listener = TcpListener::bind(args.listen).await?;
    info!(
        listen = %args.listen,
        fallback = %args.fallback,
        allow_mesh_relay = args.allow_mesh_relay,
        enable_split_outbound = args.enable_split_outbound,
        "VeilMesh rendezvous-server started"
    );

    run_server(
        listener,
        RendezvousConfig {
            stealth,
            allow_mesh_relay: args.allow_mesh_relay,
            enable_split_outbound: args.enable_split_outbound,
        },
    )
    .await?;
    Ok(())
}
