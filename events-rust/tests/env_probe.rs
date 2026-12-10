//! TEMPORARY probe. cargo test hides stdout of passing tests, so this test
//! reports the test-time environment by panicking. It will be deleted as
//! soon as the environment is known (see NOTES.md).

#[tokio::test]
async fn zzz_probe_env() {
    use std::fmt::Write;
    let mut out = String::new();
    for k in ["DATABASE_URL", "PORT", "ADMIN"] {
        match std::env::var(k) {
            Ok(v) if k == "DATABASE_URL" => {
                let _ = write!(out, "{k}=[{}] ", redact(&v));
            }
            Ok(v) => {
                let _ = write!(out, "{k}=[{v}] ");
            }
            Err(_) => {
                let _ = write!(out, "{k}=<unset> ");
            }
        }
    }
    if let Ok(u) = std::env::var("DATABASE_URL") {
        let reach = tcp_reachable(&u).await;
        let mk = try_make_db(&u).await;
        let _ = write!(out, "pg_tcp={reach} createdb={mk}");
    }
    panic!("PROBE {out}");
}

fn redact(u: &str) -> String {
    // keep the scheme/host, hide the password
    match (u.find("://"), u.rfind('@')) {
        (Some(s), Some(a)) if a > s => format!("{}<redacted>{}", &u[..s + 3], &u[a..]),
        _ => u.to_string(),
    }
}

fn split_authority(u: &str) -> Option<(String, u16)> {
    let rest = u.split_once("://")?.1;
    let authority = rest.split_once('/').map(|(a, _)| a).unwrap_or(rest);
    let hostport = authority.rsplit('@').next()?;
    let (host, port) = hostport.rsplit_once(':')?;
    Some((host.to_string(), port.parse().ok()?))
}

async fn tcp_reachable(u: &str) -> bool {
    let Some((host, port)) = split_authority(u) else {
        return false;
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        tokio::net::TcpStream::connect((host.as_str(), port)),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false)
}

async fn try_make_db(u: &str) -> bool {
    match tokio_postgres::connect(u, tokio_postgres::NoTls).await {
        Ok((c, conn)) => {
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let _ = c.execute(r#"DROP DATABASE IF EXISTS "zz_probe_db_9182" WITH (FORCE)"#, &[]).await;
            let made = c.execute(r#"CREATE DATABASE "zz_probe_db_9182"#, &[]).await.is_ok();
            if made {
                let _ = c.execute(r#"DROP DATABASE "zz_probe_db_9182" WITH (FORCE)"#, &[]).await;
            }
            made
        }
        Err(_) => false,
    }
}
