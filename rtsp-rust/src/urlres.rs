use url::Url;

/// Resolve an RTSP `a=control` value against a base URL.
/// - an absolute URL is used as is
/// - `*` means the base
/// - anything else is resolved relative to the base per RFC 3986
pub fn resolve_control(base: &Url, control: &str) -> Url {
    let c = control.trim();
    if c == "*" {
        return base.clone();
    }
    if let Ok(u) = Url::parse(c) {
        if u.scheme() != "rtsp" && u.scheme() != "rtspu" && u.scheme() != "rtsps" {
            // parsed with a non-relative scheme we do not expect; treat as absolute anyway
            return u;
        }
        if u.scheme().starts_with("rtsp") && u.host_str().is_some() {
            return u;
        }
    }
    base.join(c).unwrap_or_else(|_| base.clone())
}

/// The base for resolving controls: Content-Base, else Content-Location,
/// else the URL that was described.
pub fn describe_base(
    described: &Url,
    content_base: Option<&str>,
    content_location: Option<&str>,
) -> Url {
    if let Some(cb) = content_base {
        if let Ok(u) = Url::parse(cb.trim()) {
            return u;
        }
    }
    if let Some(cl) = content_location {
        let cl = cl.trim();
        if let Ok(u) = Url::parse(cl) {
            if u.host_str().is_some() {
                return u;
            }
        }
        if let Ok(u) = described.join(cl) {
            return u;
        }
    }
    described.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn relative_resolution() {
        let base = u("rtsp://h:554/dir/live");
        assert_eq!(
            resolve_control(&base, "trackID=1").as_str(),
            "rtsp://h:554/dir/trackID=1"
        );
        assert_eq!(
            resolve_control(&base, "rtsp://other:554/x").as_str(),
            "rtsp://other:554/x"
        );
        assert_eq!(resolve_control(&base, "*").as_str(), "rtsp://h:554/dir/live");
        assert_eq!(
            resolve_control(&base, "./sub/t1").as_str(),
            "rtsp://h:554/dir/sub/t1"
        );
        assert_eq!(
            resolve_control(&base, "/abs/t2").as_str(),
            "rtsp://h:554/abs/t2"
        );
    }

    #[test]
    fn base_precedence() {
        let d = u("rtsp://h:554/dir/live");
        assert_eq!(
            describe_base(&d, Some("rtsp://h:554/cb/"), Some("rtsp://h:554/cl/")).as_str(),
            "rtsp://h:554/cb/"
        );
        assert_eq!(
            describe_base(&d, None, Some("rtsp://h:554/cl/")).as_str(),
            "rtsp://h:554/cl/"
        );
        assert_eq!(describe_base(&d, None, None).as_str(), "rtsp://h:554/dir/live");
        // relative Content-Location resolves against the described URL
        assert_eq!(
            describe_base(&d, None, Some("other/")).as_str(),
            "rtsp://h:554/dir/other/"
        );
    }
}
