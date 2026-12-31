use super::*;
use chrono::Datelike;
use olem_desktop::usage::LocalOlemGain;
use std::fmt::Write;

const ESTIMATE_TIP: &str = "按 4 字节约 1 Token 估算，扣除展开与补读。空白表示无记录。调用来自宿主会话，事件来自本地统计，两者不一一对应。";

pub(super) fn host(id: &str) -> &str {
    match id {
        "claude" => "Claude Code",
        "codex" => "Codex",
        "pi" => "Pi",
        "agy" => "Antigravity",
        "dsh" => "DeepSeek Harness",
        "codebuddy" => "CodeBuddy",
        "kimi" => "Kimi Code",
        "qoder" => "Qoder",
        "custom" => "自定义宿主",
        _ => id,
    }
}
fn tool_label(name: &str) -> &str {
    if name == "unknown" { "未分类" } else { name }
}
pub(super) fn csv(r: &Report) -> String {
    let mut s = String::from(
        "\u{feff}开始日期,结束日期,工具,调用次数,预估净节省 Token,净节省字节,Claude Code,Codex,Pi,Antigravity,DeepSeek Harness\r\n",
    );
    for tool in &r.tools {
        let calls = |k: &str| {
            tool.by_host
                .get(k)
                .map(usize::to_string)
                .unwrap_or_default()
        };
        let label = tool_label(&tool.name);
        let safe = if label.trim_start().starts_with(['=', '+', '-', '@']) {
            "'"
        } else {
            ""
        };
        write!(
            s,
            "{},{},\"{}{}\",{},{},{},{},{},{},{},{}\r\n",
            r.start,
            r.end,
            safe,
            label.replace('"', "\"\""),
            tool.calls.map(|v| v.to_string()).unwrap_or_default(),
            tool.net_saved_tokens
                .map(|v| v.to_string())
                .unwrap_or_default(),
            tool.net_saved_bytes
                .map(|v| v.to_string())
                .unwrap_or_default(),
            calls("claude"),
            calls("codex"),
            calls("pi"),
            calls("agy"),
            calls("dsh")
        )
        .unwrap();
    }
    s
}
fn tool_help(name: &str) -> &'static str {
    match name {
        "olem_explore" => "代码检索",
        "olem_apply" => "应用修改",
        "olem_verify" => "运行验证",
        "olem_code_mode" => "代码模式",
        "olem_impact" => "影响分析",
        "olem_exec" => "命令执行",
        "olem_exec_slice" => "分段执行",
        _ => "历史记录",
    }
}

fn percentage(share: f64) -> String {
    if share > 0. && share < 0.01 {
        "<1%".into()
    } else if share > 0.99 && share < 1. {
        ">99%".into()
    } else {
        format!("{:.0}%", share * 100.)
    }
}
impl Metric {
    pub(super) fn ink(self, t: Palette) -> Color {
        match self {
            Self::Savings => t.plot,
            Self::Calls => t.accent,
            Self::Events => t.green,
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Savings => "净节省",
            Self::Calls => "调用",
            Self::Events => "事件",
        }
    }

    pub(super) fn daily(self, day: &Day) -> Option<i128> {
        match self {
            Self::Savings => day.totals.net_saved_tokens,
            Self::Calls => day.observed_calls().map(|v| v as i128),
            Self::Events => day.totals.local.as_ref().map(|l| l.event_count as i128),
        }
    }
}

pub(super) fn comparison(ui: &mut Ui<'_>, t: Palette, r: &Report) {
    if let (Some(value), Some(base)) = (
        r.totals.net_saved_tokens,
        r.previous.as_ref().and_then(|p| p.net_saved_tokens),
    ) && base != 0
    {
        let pct = (value as f64 - base as f64) / base.unsigned_abs() as f64 * 100.;
        ui.text(format!("净节省较上期  {pct:+.1}%"))
            .text_size(12.)
            .tabular_nums(true)
            .text_color(if pct < 0. { t.dim } else { t.green });
    } else if r.totals.savings_coverage == Coverage::Partial {
        ui.text("部分节省记录").text_size(12.).muted();
    }
}

fn figure(ui: &mut Ui<'_>, t: Palette, r: &Report, metric: Metric, compact: bool) -> bool {
    let (index, title, value, unit, detail) = match metric {
        Metric::Savings => {
            let last = r
                .daily
                .last()
                .filter(|day| day.date == r.end)
                .and_then(|day| day.totals.net_saved_tokens);
            let label = if r.end == chrono::Local::now().date_naive() {
                "今日".into()
            } else {
                r.end.format("%m/%d").to_string()
            };
            (
                "01",
                "预估净节省",
                r.totals.net_saved_tokens,
                "Token",
                if r.start == r.end {
                    "按 4 字节估算 1 Token".into()
                } else {
                    format!("{label} {} Token", number(last))
                },
            )
        }
        Metric::Calls => {
            let calls = r.observed_calls();
            let active = r
                .daily
                .iter()
                .filter(|d| d.observed_calls().is_some_and(|n| n > 0))
                .count();
            (
                "02",
                "Olem 调用次数",
                calls.map(|v| v as i128),
                "次",
                format!("活跃 {} 天", number(calls.map(|_| active))),
            )
        }
        Metric::Events => {
            let local = r.totals.local.as_ref();
            (
                "03",
                "本地事件",
                local.map(|l| l.event_count as i128),
                "条",
                format!("脱敏 {} 次", number(local.map(|l| l.redaction_count))),
            )
        }
    };
    let amount = number(value);
    let ink = metric.ink(t);
    let mut row = ui
        .row()
        .w_fill()
        .gap(8)
        .items_center()
        .px(if compact { 16 } else { 20 })
        .h(if compact { 132 } else { 188 })
        .bg(t.card)
        .rounded(17)
        .border(1, t.line);
    if compact {
        row = row
            .hover(|s| s.bg(ink.alpha(0.055)))
            .active(|s| s.bg(ink.alpha(0.1)));
    }
    let (pressed, response) = row.children_with_response(|ui| {
        let width = if !compact {
            203.
        } else if metric == Metric::Savings && (amount.len() > 9 || detail.chars().count() > 18) {
            177.
        } else {
            143.
        };
        let pressed = ui.column().w(width).gap(6).children(|ui| {
            let pressed = ui.row().items_center().gap(0).h(24).children(|ui| {
                ui.text(format!("{index}  ·  "))
                    .text_size(13.)
                    .text_color(t.dim);
                if compact {
                    ui.button(title)
                        .small()
                        .link()
                        .tooltip(format!("展开每日{}", metric.label()))
                        .clicked()
                } else {
                    ui.text(title).text_size(15.).text_color(t.body);
                    false
                }
            });
            let size = if compact { 32.0_f32 } else { 42.0_f32 };
            let unit_w = if unit == "Token" { 46. } else { 18. };
            let digits = amount.chars().count() as f32;
            let size = size.min((width - unit_w - 8.) / (digits * 0.58)).max(17.);
            ui.row()
                .w_fill()
                .items_center()
                .h(if compact { 44 } else { 58 })
                .children(|ui| {
                    ui.row()
                        .max_w(width)
                        .gap(6)
                        .items_baseline()
                        .children(|ui| {
                            ui.column().max_w(width - unit_w - 8.).children(|ui| {
                                ui.text(&amount)
                                    .text_size(size)
                                    .font_weight(FontWeight(500))
                                    .tabular_nums(true)
                                    .text_color(if value.is_some() { ink } else { t.dim })
                                    .truncate()
                                    .tooltip(&amount);
                            });
                            if value.is_some() {
                                ui.text(unit).text_size(15.).text_color(t.dim);
                            }
                        });
                });
            ui.text(if value.is_none() {
                "暂无记录"
            } else {
                &detail
            })
            .w_fill()
            .text_size(12.5)
            .muted()
            .truncate()
            .tooltip(&detail);
            pressed
        });
        charts::trend(ui, t, r, metric, compact);
        pressed
    });
    if compact && response.hovered() {
        ui.set_cursor(CursorIcon::Pointer);
    }
    compact && (pressed || response.clicked())
}

pub(super) fn summary(ui: &mut Ui<'_>, t: Palette, r: &Report, selected: &mut Metric) {
    if r.totals.local.is_none()
        && r.totals.net_saved_tokens.is_none()
        && r.observed_calls().is_none()
    {
        ui.column()
            .w_fill()
            .p(26)
            .gap(8)
            .rounded(17)
            .bg(t.card)
            .border(1, t.line)
            .children(|ui| {
                ui.text("这段时间还没有用量记录")
                    .text_size(19.)
                    .font_semibold();
                note(ui, "在已接入的宿主中调用 Olem 后，点击刷新即可查看用量。");
            });
        return;
    }
    let current = *selected;
    ui.key(current.label(), |ui| {
        figure(ui, t, r, current, false);
        ui.row().w_fill().gap(12).children(|ui| {
            for metric in [Metric::Savings, Metric::Calls, Metric::Events] {
                if current != metric && figure(ui, t, r, metric, true) {
                    *selected = metric;
                }
            }
        });
    });
}
pub(super) fn estimate_tip(ui: &mut Ui<'_>) {
    ui.button("计算方式")
        .icon(Icon::Info)
        .icon_only()
        .small()
        .ghost()
        .tooltip(ESTIMATE_TIP);
}
fn host_shares(ui: &mut Ui<'_>, t: Palette, r: &Report) {
    let total = r.observed_calls();
    let mut hosts: Vec<_> = r
        .hosts
        .iter()
        .filter(|h| h.calls.is_some_and(|n| n > 0))
        .collect();
    hosts.sort_by_key(|h| std::cmp::Reverse(h.calls));
    ui.row().w_fill().h(26).items_center().children(|ui| {
        heading(ui, "宿主调用占比");
        ui.spacer();
        if let Some(n) = total {
            ui.text(format!("共 {} 次", number(Some(n))))
                .text_size(12.)
                .muted();
        }
    });
    if hosts.is_empty() {
        note(
            ui,
            if total.is_none() {
                "没有可核实的宿主记录。"
            } else {
                "此期间没有宿主调用。"
            },
        );
    }
    ui.column().w_fill().gap(0).children(|ui| {
        for h in hosts {
            ui.row()
                .w_fill()
                .h(38)
                .items_center()
                .gap(7)
                .children(|ui| {
                    host_logo(ui, &h.host, 20.);
                    ui.text(if h.host == "dsh" && ui.window_size().0 < 720. {
                        "DeepSeek"
                    } else {
                        host(&h.host)
                    })
                    .w_fill()
                    .text_size(13.)
                    .truncate()
                    .tooltip(host(&h.host));
                    ui.column().w(52).children(|ui| {
                        charts::meter(
                            ui,
                            t,
                            t.accent,
                            h.calls.unwrap_or_default() as u128,
                            total.unwrap_or_default() as u128,
                        );
                    });
                    ui.text(number(h.calls))
                        .w(46)
                        .text_size(13.)
                        .tabular_nums(true)
                        .text_align(Align::End)
                        .truncate()
                        .tooltip(format!(
                            "{} 次调用，其中 {} 次未归属项目",
                            number(h.calls),
                            number(Some(h.unassigned))
                        ));
                    ui.text(h.share.map(percentage).unwrap_or_else(|| "—".into()))
                        .w(40)
                        .text_size(12.)
                        .text_align(Align::End)
                        .tabular_nums(true)
                        .muted();
                });
        }
    });
}
fn ledger(ui: &mut Ui<'_>, t: Palette, local: Option<&LocalOlemGain>) {
    ui.row().w_fill().h(26).items_center().children(|ui| {
        heading(ui, "本地节省构成");
    });
    let Some(local) = local else {
        note(ui, "没有可核实的本地执行记录。");
        return;
    };
    let rows = [
        ("重复读取节省", local.duplicate_read_saved_bytes, '+'),
        ("日志折叠节省", local.log_saved_bytes, '+'),
        ("展开增加", local.expanded_log_bytes, '-'),
        ("补读", local.spill_read_bytes, '-'),
    ];
    let peak = rows.iter().map(|row| row.1).max().unwrap();
    ui.column().w_fill().gap(6).children(|ui| {
        for (label, bytes, sign) in rows {
            ui.row()
                .w_fill()
                .h(22)
                .gap(8)
                .items_center()
                .children(|ui| {
                    ui.text(label)
                        .w_fill()
                        .text_size(13.)
                        .text_color(t.body)
                        .truncate();
                    ui.text(if bytes == 0 {
                        "0 B".to_owned()
                    } else {
                        format!("{sign}{} B", number(Some(bytes)))
                    })
                    .text_size(13.)
                    .tabular_nums(true);
                });
            charts::meter(
                ui,
                t,
                if sign == '+' { t.green } else { t.plot },
                bytes.into(),
                peak.into(),
            );
        }
    });
    ui.separator();
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text("净节省").w_fill().font_semibold();
        ui.text(format!("{} B", number(Some(local.net_saved_bytes))))
            .font_semibold()
            .tabular_nums(true)
            .text_color(if local.net_saved_bytes < 0 {
                t.danger
            } else {
                t.accent
            });
    });
}
impl Desktop {
    pub(super) fn filters(&mut self, ui: &mut Ui<'_>) {
        let periods = [
            (Period::Today, "今日"),
            (Period::Week, "7 天"),
            (Period::Fortnight, "14 天"),
            (Period::Month, "30 天"),
            (Period::All, "全部"),
            (Period::Custom, "自定义"),
        ];
        if ui
            .segmented(&mut self.period)
            .small()
            .aria_label("统计周期")
            .children(|s| {
                for (v, label) in periods {
                    s.item(v, label);
                }
            })
        {
            if self.period == Period::Custom && self.custom.is_none() {
                let convert = |d: chrono::NaiveDate| {
                    cpui::Date::new(d.year(), d.month() as u8, d.day() as u8)
                };
                self.custom = self
                    .report
                    .as_ref()
                    .and_then(|r| convert(r.start).zip(convert(r.end)))
                    .or_else(|| Some((cpui::Date::today(), cpui::Date::today())));
            }
            self.query(false, None);
        }
    }
    fn tools(&mut self, ui: &mut Ui<'_>, t: Palette, r: &Report, width: f32) {
        ui.row()
            .w_fill()
            .h(34)
            .items_center()
            .gap(6)
            .children(|ui| {
                heading(ui, "工具使用情况");
                ui.button("统计口径")
                    .icon(Icon::Info)
                    .icon_only()
                    .ghost()
                    .small()
                    .tooltip("次数来自宿主中的实际请求。收益来自本地节省记录，补读成本归入检索。横线表示没有可验证的数据。");
                ui.spacer();
                if ui
                    .button("导出 CSV")
                    .icon(Icon::Download)
                    .small()
                    .ghost()
                    .clicked()
                {
                    self.export = Some(csv(r));
                    let file = format!("olem-tools-{}-{}.csv", r.start, r.end);
                    ui.show_file_dialog(
                        "export",
                        FileDialog::save_file()
                            .filter("CSV", &["csv"])
                            .file_name(file),
                    );
                }
            });
        let call_w = width * 0.24;
        let saved_w = width * 0.25;
        ui.row()
            .w_fill()
            .h(32)
            .px(8)
            .gap(12)
            .items_center()
            .children(|ui| {
                ui.text("工具").w_fill().text_size(12.).muted();
                ui.row().w(call_w).items_center().gap(8).children(|ui| {
                    ui.text("占比")
                        .w_fill()
                        .text_align(Align::End)
                        .text_size(12.)
                        .muted();
                    ui.text("调用次数")
                        .w(78)
                        .text_align(Align::End)
                        .text_size(12.)
                        .muted();
                });
                ui.text("预估净节省 Token")
                    .w(saved_w)
                    .text_align(Align::End)
                    .text_size(12.)
                    .muted();
            });
        let total = r.tools.iter().filter_map(|tool| tool.calls).sum::<usize>();
        ui.column().w_fill().px(8).pb(6).gap(0).children(|ui| {
            if r.tools.is_empty() {
                ui.row().w_fill().h(46).items_center().children(|ui| {
                    note(ui, "此期间没有可统计的工具调用。");
                });
            }
            for tool in &r.tools {
                let help = tool_help(&tool.name);
                ui.separator();
                ui.row()
                    .w_fill()
                    .h(42)
                    .hover(|s| s.bg(t.nav.alpha(0.65)))
                    .items_center()
                    .gap(12)
                    .children(|ui| {
                        ui.row().w_fill().gap(10).items_center().children(|ui| {
                            ui.text(tool_label(&tool.name))
                                .mono()
                                .text_size(13.)
                                .font_medium()
                                .truncate()
                                .tooltip(help);
                            ui.text(help).muted().text_size(12.);
                        });
                        ui.row().w(call_w).items_center().gap(8).children(|ui| {
                            let share = tool
                                .calls
                                .filter(|_| total > 0)
                                .map(|n| percentage(n as f64 / total as f64));
                            ui.text(share.as_deref().unwrap_or("—"))
                                .w_fill()
                                .text_size(12.)
                                .muted()
                                .tabular_nums(true)
                                .text_align(Align::End);
                            let detail = tool
                                .by_host
                                .iter()
                                .map(|(id, n)| format!("{}  {n}", host(id)))
                                .collect::<Vec<_>>()
                                .join("\n");
                            ui.text(number(tool.calls))
                                .w(78)
                                .truncate()
                                .text_align(Align::End)
                                .tabular_nums(true)
                                .tooltip(if detail.is_empty() {
                                    "没有更多调用明细".to_owned()
                                } else {
                                    detail
                                });
                        });
                        let color = match tool.net_saved_tokens {
                            Some(n) if n < 0 => t.danger,
                            Some(n) if n > 0 => t.accent,
                            _ => t.dim,
                        };
                        ui.text(number(tool.net_saved_tokens))
                            .w(saved_w)
                            .truncate()
                            .font_semibold()
                            .text_align(Align::End)
                            .tabular_nums(true)
                            .text_color(color)
                            .tooltip(
                                tool.net_saved_bytes
                                    .map(|n| format!("{} 字节", number(Some(n))))
                                    .unwrap_or_else(|| "没有可核实的收益记录".into()),
                            );
                    });
            }
        });
    }
    pub(super) fn usage(&mut self, ui: &mut Ui<'_>, t: Palette, width: f32) {
        let Some(r) = self.report.clone() else {
            card(ui, t, |ui| {
                ui.column().w_fill().h(240).children(|ui| {
                    ui.empty(if self.loading {
                        "正在读取本机用量…"
                    } else {
                        "暂无统计数据"
                    })
                    .icon(if self.loading {
                        Icon::Loader
                    } else {
                        Icon::Database
                    })
                    .description("点击右上角的刷新按钮，重新读取本机用量。");
                });
            });
            return;
        };
        let r = &*r;
        let range = if self.period == Period::All {
            "全部历史".to_owned()
        } else if r.start == r.end {
            r.start.to_string()
        } else {
            format!("{} 至 {}", r.start, r.end)
        };
        ui.column().w_fill().gap(12).children(|ui| {
            ui.row()
                .w_fill()
                .h(28)
                .gap(6)
                .items_center()
                .children(|ui| {
                    ui.text("用量趋势").text_size(18.).font_semibold();
                    estimate_tip(ui);
                    comparison(ui, t, r);
                    ui.text(&range)
                        .w_fill()
                        .text_align(Align::End)
                        .text_size(12.)
                        .muted()
                        .tabular_nums(true)
                        .truncate()
                        .tooltip(&range);
                });
            summary(ui, t, r, &mut self.trend_metric);
        });
        ui.row()
            .w_fill()
            .px(8)
            .py(4)
            .gap(20)
            .items_start()
            .children(|ui| {
                ui.column()
                    .w_fill()
                    .gap(10)
                    .children(|ui| host_shares(ui, t, r));
                ui.column().w(1).h_fill().bg(t.line).children(|_| {});
                ui.column()
                    .w_fill()
                    .gap(10)
                    .children(|ui| ledger(ui, t, r.totals.local.as_ref()));
            });
        ui.separator();
        ui.column()
            .w_fill()
            .gap(0)
            .children(|ui| self.tools(ui, t, r, width));
    }
}
