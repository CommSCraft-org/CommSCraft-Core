//! Liveness and readiness for container platforms (kubelet probes, load balancers): HTTPS
//! without authentication, so the answer says nothing but "live" and "ready" or "not ready" –
//! no version, no counts, no names (SRV-SR-11).

use crate::admin::Status;
use crate::{Request, Response};

/// `GET /livez`: the process serves requests. `GET /readyz`: the SIP listener is up and the
/// node is not draining (a draining node hands its users over and must get no new ones).
pub fn handle(req: &Request, status: &Status) -> Response {
    if req.method != "GET" {
        return Response::error(405, "method not allowed");
    }
    match req.path.as_str() {
        "/livez" => Response::new(200, "text/plain", "live\n"),
        // SRV-SR-45: a node that cannot write its audit lines takes no new work.
        "/readyz" if status.ready && !status.draining && !status.audit_failing => {
            Response::new(200, "text/plain", "ready\n")
        }
        "/readyz" => Response::new(503, "text/plain", "not ready\n"),
        _ => Response::error(404, "not found"),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn get(path: &str) -> Request {
        Request {
            method: "GET".into(),
            path: path.into(),
            query: String::new(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    #[test]
    fn probes_tell_only_live_and_ready() {
        let mut s = Status {
            version: "9.9.9".into(),
            registered_endpoints: 42,
            ..Status::default()
        };
        assert_eq!(handle(&get("/livez"), &s).status, 200);
        assert_eq!(handle(&get("/readyz"), &s).status, 503);
        s.ready = true;
        let r = handle(&get("/readyz"), &s);
        assert_eq!((r.status, r.body.as_slice()), (200, b"ready\n".as_slice()));
        s.draining = true;
        assert_eq!(handle(&get("/readyz"), &s).status, 503);
        // SRV-SR-45: audit lines that cannot be written take the node out of service.
        s.draining = false;
        s.audit_failing = true;
        assert_eq!(handle(&get("/readyz"), &s).status, 503);
        assert_eq!(handle(&get("/livez"), &s).status, 200, "still live");
        s.audit_failing = false;
        assert_eq!(handle(&get("/readyz"), &s).status, 200);
        s.draining = true;
        for r in [
            handle(&get("/livez"), &s),
            handle(&get("/readyz"), &s),
            handle(&get("/v1/status"), &s),
        ] {
            let body = String::from_utf8(r.body).unwrap();
            assert!(!body.contains("9.9.9") && !body.contains("42"), "{body}");
        }
        assert_eq!(handle(&get("/v1/status"), &s).status, 404);
        let mut post = get("/livez");
        post.method = "POST".into();
        assert_eq!(handle(&post, &s).status, 405);
    }
}
