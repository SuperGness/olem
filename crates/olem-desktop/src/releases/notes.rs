use linkify::{LinkFinder, LinkKind};
use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd, TextMergeStream};
use std::rc::Rc;

pub struct Block {
    pub depth: usize,
    pub marker: Option<String>,
    pub quoted: bool,
    pub content: Content,
}

pub enum Content {
    Text(Option<HeadingLevel>, Vec<Span>),
    Code(String),
    Rule,
}

pub struct Span {
    pub text: String,
    pub code: bool,
    pub strong: bool,
    pub emphasis: bool,
    pub strike: bool,
    pub link: Option<Rc<str>>,
}

fn code_block<'a>(events: &mut impl Iterator<Item = Event<'a>>) -> String {
    let mut code = String::new();
    for event in events {
        match event {
            Event::Text(text) => code.push_str(&text),
            Event::End(TagEnd::CodeBlock) => break,
            _ => unreachable!("代码块只包含文本"),
        }
    }
    if code.ends_with('\n') {
        code.pop();
    }
    code
}

pub fn parse(body: &str) -> Vec<Block> {
    let mut finder = LinkFinder::new();
    finder.kinds(&[LinkKind::Url]);
    let options = Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
    let mut events = TextMergeStream::new(Parser::new_ext(body, options));
    let mut blocks = Vec::new();
    let mut lists = Vec::new();
    let mut marker = None;
    let mut quotes = 0usize;
    let mut heading = None;
    let mut spans = Vec::new();
    let (mut strong, mut emphasis, mut strike) = (0usize, 0usize, 0usize);
    let mut link = None;
    while let Some(event) = events.next() {
        let mut push = |text: &str, code, link: Option<Rc<str>>| {
            spans.push(Span {
                text: text.to_owned(),
                code,
                strong: strong > 0,
                emphasis: emphasis > 0,
                strike: strike > 0,
                // 更新说明来自发布服务，只有网页链接可以交给系统浏览器打开。
                link: link.filter(|url| url.starts_with("https://") || url.starts_with("http://")),
            });
        };
        match event {
            Event::Start(Tag::Strong) => strong += 1,
            Event::End(TagEnd::Strong) => strong -= 1,
            Event::Start(Tag::Emphasis) => emphasis += 1,
            Event::End(TagEnd::Emphasis) => emphasis -= 1,
            Event::Start(Tag::Strikethrough) => strike += 1,
            Event::End(TagEnd::Strikethrough) => strike -= 1,
            Event::Start(Tag::Link { dest_url, .. }) => link = Some(Rc::from(dest_url.as_ref())),
            Event::End(TagEnd::Link) => link = None,
            Event::Text(text) if link.is_none() => {
                // 发布脚本在末尾直接附上完整变更对比网址。
                for part in finder.spans(&text) {
                    let url = part.kind().map(|_| Rc::from(part.as_str()));
                    push(part.as_str(), false, url);
                }
            }
            Event::Text(text) => push(&text, false, link.clone()),
            Event::Code(text) => push(&text, true, link.clone()),
            Event::SoftBreak | Event::HardBreak => push("\n", false, None),
            Event::Html(text) | Event::InlineHtml(text) => push(&text, false, None),
            // 图片只显示替代文本，不加载外部资源。
            Event::Start(Tag::Image { .. }) | Event::End(TagEnd::Image) => {}
            _ => {
                let mut emit = |content| {
                    blocks.push(Block {
                        depth: lists.len(),
                        marker: marker.take(),
                        quoted: quotes > 0,
                        content,
                    })
                };
                // 紧凑列表没有段落标签，进入子列表前也要结束当前条目的正文。
                if !spans.is_empty() {
                    emit(Content::Text(heading, std::mem::take(&mut spans)));
                }
                match event {
                    Event::Start(Tag::Heading { level, .. }) => heading = Some(level),
                    Event::End(TagEnd::Heading(_)) => heading = None,
                    Event::Start(Tag::List(start)) => lists.push(start),
                    Event::End(TagEnd::List(_)) => {
                        lists.pop();
                    }
                    Event::Start(Tag::Item) => {
                        marker = Some(match lists.last_mut().unwrap() {
                            Some(n) => {
                                let label = format!("{n}.");
                                *n += 1;
                                label
                            }
                            None => "•".into(),
                        });
                    }
                    Event::End(TagEnd::Item) => marker = None,
                    Event::TaskListMarker(done) => {
                        marker = Some(if done { "☑" } else { "☐" }.into())
                    }
                    Event::Start(Tag::BlockQuote(_)) => quotes += 1,
                    Event::End(TagEnd::BlockQuote(_)) => quotes -= 1,
                    Event::Start(Tag::CodeBlock(_)) => emit(Content::Code(code_block(&mut events))),
                    Event::Rule => emit(Content::Rule),
                    _ => {}
                }
            }
        }
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_items_keep_their_markers_and_formatting() {
        let blocks = parse("3. **更新** `olem`\n   - *修复*\n4. 说明\n\n> ~~旧用法~~");
        let markers: Vec<_> = blocks
            .iter()
            .map(|b| (b.depth, b.marker.as_deref()))
            .collect();
        assert_eq!(
            markers,
            [(1, Some("3.")), (2, Some("•")), (1, Some("4.")), (0, None)]
        );
        let Content::Text(None, spans) = &blocks[0].content else {
            panic!()
        };
        assert!(spans[0].strong && spans[0].text == "更新");
        assert!(spans[2].code && !spans[2].strong && spans[2].text == "olem");
        assert!(matches!(&blocks[1].content, Content::Text(_, s) if s[0].emphasis));
        assert!(blocks[3].quoted);
        assert!(matches!(&blocks[3].content, Content::Text(_, s) if s[0].strike));
    }

    #[test]
    fn commit_and_manual_links_keep_their_labels_and_web_targets() {
        let url =
            "https://github.com/SuperGness/olem/commit/0123456789abcdef0123456789abcdef01234567";
        let blocks = parse(&format!(
            "- 优化查询 ([`0123456`]({url})) [说明](https://example.org) [本地](file:///tmp) https://example.org/diff"
        ));
        let Content::Text(_, spans) = &blocks[0].content else {
            panic!()
        };
        let links: Vec<_> = spans
            .iter()
            .filter_map(|s| Some((s.text.as_str(), s.link.as_deref()?, s.code)))
            .collect();
        assert_eq!(
            links,
            [
                ("0123456", url, true),
                ("说明", "https://example.org", false),
                (
                    "https://example.org/diff",
                    "https://example.org/diff",
                    false
                ),
            ]
        );
        assert!(spans.iter().any(|s| s.text == "本地" && s.link.is_none()));
    }

    #[test]
    fn markdown_links_keep_balanced_parentheses_and_exclude_titles() {
        let blocks = parse(r#"[说明](https://example.org/a_(b) "标题")。"#);
        let Content::Text(_, spans) = &blocks[0].content else {
            panic!()
        };
        assert_eq!(spans[0].text, "说明");
        assert_eq!(spans[0].link.as_deref(), Some("https://example.org/a_(b)"));
        assert_eq!(spans[1].text, "。");
        assert!(spans[1].link.is_none());
    }

    #[test]
    fn underscores_in_names_and_bare_urls_remain_literal() {
        let url = "https://example.org/olem_linux_x86_64.tar.gz";
        let blocks = parse(&format!("abc_def_ghi {url} _说明_"));
        let Content::Text(_, spans) = &blocks[0].content else {
            panic!()
        };
        assert_eq!(spans[0].text, "abc_def_ghi ");
        assert!(!spans[0].emphasis);
        assert_eq!(spans[1].text, url);
        assert_eq!(spans[1].link.as_deref(), Some(url));
        assert!(spans.iter().any(|s| s.emphasis && s.text == "说明"));
    }

    #[test]
    fn code_blocks_preserve_markdown_and_indentation() {
        let blocks = parse("```bash\r\n# **安装**\r\n  olem update\r\n```\r\n\r\n---");
        assert!(matches!(&blocks[0].content, Content::Code(s) if s == "# **安装**\n  olem update"));
        assert!(matches!(blocks[1].content, Content::Rule));
        assert!(parse(" \r\n\t").is_empty());
    }
}
