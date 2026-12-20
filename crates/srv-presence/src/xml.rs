//! Writes a parsed element back as XML (the published data is stored and sent as text).
//!
//! The bounded reader (`commscraft-xml`) resolves element namespaces and keeps attribute names as
//! written. Writing declares the default namespace wherever it changes; the only attribute
//! prefixes accepted are `xml` (implicit) and `xsi` (declared where used) – anything else is
//! refused, so stored data never carries an unbound prefix.

use commscraft_xml::{escape, Element, Node};

pub const NS_XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";

/// Serialises `e`; `None` if it uses an attribute prefix other than `xml` or `xsi`.
pub fn write(e: &Element) -> Option<String> {
    let mut out = String::new();
    // Explicit stack (no recursion): open with the parent's namespace, text, close.
    enum Step<'a> {
        Open(&'a Element, Option<&'a str>),
        Text(&'a str),
        Close(&'a str),
    }
    let mut stack = vec![Step::Open(e, None)];
    while let Some(step) = stack.pop() {
        match step {
            Step::Close(name) => {
                out.push_str("</");
                out.push_str(name);
                out.push('>');
            }
            Step::Open(el, parent_ns) => {
                out.push('<');
                out.push_str(&el.name);
                let ns = el.namespace.as_deref();
                if ns != parent_ns {
                    out.push_str(&format!(" xmlns=\"{}\"", escape(ns.unwrap_or(""))));
                }
                let mut needs_xsi = false;
                for a in &el.attributes {
                    if let Some((p, _)) = a.name.split_once(':') {
                        match p {
                            "xml" => {}
                            "xsi" => needs_xsi = true,
                            _ => return None,
                        }
                    }
                }
                if needs_xsi {
                    out.push_str(&format!(" xmlns:xsi=\"{NS_XSI}\""));
                }
                for a in &el.attributes {
                    out.push_str(&format!(" {}=\"{}\"", a.name, escape(&a.value)));
                }
                if el.children.is_empty() {
                    out.push_str("/>");
                    continue;
                }
                out.push('>');
                stack.push(Step::Close(&el.name));
                for child in el.children.iter().rev() {
                    match child {
                        Node::Element(c) => stack.push(Step::Open(c, ns)),
                        Node::Text(t) => stack.push(Step::Text(t)),
                    }
                }
            }
            Step::Text(t) => out.push_str(&escape(t)),
        }
    }
    Some(out)
}
