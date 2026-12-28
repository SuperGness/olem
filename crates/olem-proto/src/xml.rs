//! Minimal, zero-dependency recursive-descent XML parser for SVN CLI output and
//! JetBrains `META-INF/plugin.xml` descriptors.
use anyhow::{Context, Result, bail, ensure};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlNode {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<XmlNode>,
    pub text: String,
}

impl XmlNode {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn child(&self, name: &str) -> Option<&XmlNode> {
        self.children.iter().find(|c| c.name == name)
    }

    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a XmlNode> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }

    pub fn child_text(&self, name: &str) -> Option<&str> {
        self.child(name).map(|c| c.text.as_str())
    }
}

const MAX_XML_DEPTH: usize = 256;

pub fn parse_xml(input: &str) -> Result<XmlNode> {
    let mut p = Parser {
        src: input.strip_prefix('\u{feff}').unwrap_or(input),
        pos: 0,
        depth: 0,
    };
    p.skip_misc()?;
    let root = p.parse_element().context("expected root XML element")?;
    p.skip_misc()?;
    ensure!(
        p.pos == p.src.len(),
        "unexpected trailing content at byte {} in XML",
        p.pos
    );
    Ok(root)
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        let trimmed = self.rest().trim_start_matches([' ', '\t', '\r', '\n']);
        self.pos = self.src.len() - trimmed.len();
    }

    fn skip_misc(&mut self) -> Result<()> {
        loop {
            self.skip_ws();
            if self.rest().starts_with("<!--") {
                self.skip_until("-->", "unterminated XML comment")?;
            } else if self.rest().starts_with("<?") {
                self.skip_until("?>", "unterminated XML processing instruction")?;
            } else if self.rest().starts_with("<!DOCTYPE") {
                self.skip_doctype()?;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn skip_until(&mut self, delim: &str, err: &'static str) -> Result<()> {
        let start = self.pos;
        let offset = self
            .rest()
            .find(delim)
            .with_context(|| format!("{err} at byte {start}"))?;
        self.pos += offset + delim.len();
        Ok(())
    }

    fn skip_doctype(&mut self) -> Result<()> {
        let start = self.pos;
        let mut depth = 0usize;
        let mut quote: Option<u8> = None;
        let bytes = self.src.as_bytes();
        while self.pos < bytes.len() {
            let b = bytes[self.pos];
            self.pos += 1;
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
                continue;
            }
            match b {
                b'\'' | b'"' => quote = Some(b),
                b'<' => depth += 1,
                b'>' => {
                    if depth <= 1 {
                        return Ok(());
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
        bail!("unterminated XML DOCTYPE starting at byte {start}");
    }

    fn parse_name(&mut self) -> Result<&'a str> {
        let rest = self.rest();
        let len = rest
            .char_indices()
            .take_while(|(_, c)| {
                !c.is_whitespace() && !matches!(c, '/' | '>' | '=' | '"' | '\'' | '<')
            })
            .map(|(i, c)| i + c.len_utf8())
            .last()
            .unwrap_or(0);
        ensure!(len > 0, "expected XML name at byte {}", self.pos);
        let name = &rest[..len];
        self.pos += len;
        Ok(name)
    }

    fn parse_element(&mut self) -> Result<XmlNode> {
        ensure!(
            self.depth < MAX_XML_DEPTH,
            "XML nesting depth exceeds limit ({MAX_XML_DEPTH})"
        );
        self.depth += 1;
        let result = self.parse_element_inner();
        self.depth -= 1;
        result
    }

    fn parse_element_inner(&mut self) -> Result<XmlNode> {
        ensure!(
            self.rest().starts_with('<'),
            "expected '<' at byte {}",
            self.pos
        );
        self.pos += 1;
        let name = self.parse_name()?.to_owned();
        let mut attrs = Vec::new();
        let self_closing = loop {
            self.skip_ws();
            if self.rest().starts_with("/>") {
                self.pos += 2;
                break true;
            }
            if self.rest().starts_with('>') {
                self.pos += 1;
                break false;
            }
            let key = self.parse_name()?.to_owned();
            self.skip_ws();
            ensure!(
                self.rest().starts_with('='),
                "expected '=' after attribute '{key}' at byte {}",
                self.pos
            );
            self.pos += 1;
            self.skip_ws();
            let quote = self
                .rest()
                .bytes()
                .next()
                .filter(|&b| b == b'"' || b == b'\'')
                .with_context(|| format!("expected quote for attribute '{key}'"))?;
            self.pos += 1;
            let end = self
                .rest()
                .find(quote as char)
                .with_context(|| format!("unterminated attribute '{key}'"))?;
            let raw = &self.rest()[..end];
            self.pos += end + 1;
            attrs.push((key, decode_entities(raw)?));
        };
        let mut children = Vec::new();
        let mut text = String::new();
        if !self_closing {
            loop {
                ensure!(
                    self.pos < self.src.len(),
                    "unclosed XML element <{name}>"
                );
                if self.rest().starts_with("</") {
                    self.pos += 2;
                    let close = self.parse_name()?;
                    self.skip_ws();
                    ensure!(
                        self.rest().starts_with('>'),
                        "expected '>' in closing tag </{close}>"
                    );
                    self.pos += 1;
                    ensure!(
                        close == name,
                        "mismatched XML closing tag: expected </{name}>, got </{close}>"
                    );
                    break;
                } else if self.rest().starts_with("<!--") {
                    self.skip_until("-->", "unterminated XML comment")?;
                } else if self.rest().starts_with("<![CDATA[") {
                    self.pos += 9;
                    let end = self
                        .rest()
                        .find("]]>")
                        .context("unterminated XML CDATA section")?;
                    text.push_str(&self.rest()[..end]);
                    self.pos += end + 3;
                } else if self.rest().starts_with("<?") {
                    self.skip_until("?>", "unterminated XML processing instruction")?;
                } else if self.rest().starts_with('<') {
                    children.push(self.parse_element()?);
                } else {
                    let end = self.rest().find('<').unwrap_or(self.rest().len());
                    let raw = &self.rest()[..end];
                    self.pos += end;
                    text.push_str(&decode_entities(raw)?);
                }
            }
        }
        Ok(XmlNode {
            name,
            attrs,
            children,
            text,
        })
    }
}

fn decode_entities(input: &str) -> Result<String> {
    if !input.contains('&') {
        return Ok(input.to_owned());
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp + 1..];
        let semi = rest
            .find(';')
            .with_context(|| format!("unterminated XML entity in {input:?}"))?;
        let entity = &rest[..semi];
        rest = &rest[semi + 1..];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            "copy" => out.push('\u{00a9}'),
            "nbsp" => out.push('\u{00a0}'),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                let code = u32::from_str_radix(&entity[2..], 16)
                    .with_context(|| format!("invalid hex XML entity &{entity};"))?;
                let ch = char::from_u32(code)
                    .with_context(|| format!("invalid Unicode codepoint &{entity};"))?;
                out.push(ch);
            }
            _ if entity.starts_with('#') => {
                let code = entity[1..]
                    .parse::<u32>()
                    .with_context(|| format!("invalid numeric XML entity &{entity};"))?;
                let ch = char::from_u32(code)
                    .with_context(|| format!("invalid Unicode codepoint &{entity};"))?;
                out.push(ch);
            }
            _ => bail!("unknown XML entity &{entity};"),
        }
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_attributes_entities_cdata_comments_and_nested_elements() {
        let doc = parse_xml(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!-- comment -->\n\
             <log><logentry revision=\"42\"><msg>a &amp; b &lt;c&gt; &#x41; &#66;<![CDATA[ &raw]]></msg><paths><path action=\"M\" kind=\"file\">src/lib.rs</path></paths></logentry></log>",
        )
        .unwrap();
        let entry = doc.child("logentry").unwrap();
        assert_eq!(entry.attr("revision"), Some("42"));
        assert_eq!(entry.child_text("msg"), Some("a & b <c> A B &raw"));
        let path = entry.child("paths").unwrap().child("path").unwrap();
        assert_eq!(path.attr("action"), Some("M"));
        assert_eq!(path.text, "src/lib.rs");
    }

    #[test]
    fn accepts_common_html_entities_in_plugin_text() {
        let doc = parse_xml("<idea-plugin><name>Code &copy; &nbsp;</name></idea-plugin>").unwrap();
        assert_eq!(doc.child_text("name"), Some("Code © \u{00a0}"));
    }

    #[test]
    fn rejects_mismatched_and_unclosed_tags() {
        assert!(parse_xml("<a></b>").is_err());
        assert!(parse_xml("<a><b>").is_err());
        assert!(parse_xml("<a>&bogus;</a>").is_err());
    }

    #[test]
    fn parse_xml_rejects_excessive_nesting_depth() {
        let deep = format!("{}x{}", "<a>".repeat(300), "</a>".repeat(300));
        let err = parse_xml(&deep).unwrap_err();
        assert!(format!("{err:#}").contains("nesting depth"), "{err:#}");
    }
}
