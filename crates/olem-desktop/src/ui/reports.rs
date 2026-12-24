use super::*;
use chrono::Datelike;
use olem_desktop::usage::LocalOlemGain;
use std::fmt::Write;

const ESTIMATE_TIP: &str = "按 4 字节约 1 Token 估算，扣除展开与补读。曲线空白表示无记录。";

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
fn tool_icon(name: &str, t: Palette) -> (Icon, Color, &'static str) {
    match name {
        "olem_explore" => (Icon::Search, t.green, "代码检索"),
        "olem_apply" => (Icon::Code, t.purple, "应用修改"),
        "olem_verify" => (Icon::ShieldCheck, t.blue, "运行验证"),
        "olem_code_mode" => (Icon::Braces, t.gold, "代码模式"),
        "olem_impact" => (Icon::Layers, t.coral, "影响分析"),
        "olem_exec" => (Icon::Terminal, t.accent, "命令执行"),
        "olem_exec_slice" => (Icon::Terminal, t.accent, "分段执行"),
        _ => (Icon::History, t.dim, "历史记录"),
    }
}
pub(super) fn observed(r: &Report) -> Totals {
    let mut all = Totals {
        calls: r.totals.calls,
        by_host: r.totals.by_host.clone(),
        calls_coverage: r.totals.calls_coverage,
        ..Totals::default()
    };
    for h in &r.hosts {
        if h.unassigned > 0 {
            *all.calls.get_or_insert(0) += h.unassigned;
            *all.by_host.entry(h.host.clone()).or_default() += h.unassigned;
        }
    }
    all
}
fn change(ui: &mut Ui<'_>, t: Palette, r: &Report) {
    let delta = r.totals.net_saved_tokens.and_then(|value| {
        let base = r.previous.as_ref()?.net_saved_tokens?;
        (base != 0).then(|| (value - base) as f64 / base.unsigned_abs() as f64 * 100.)
    });
    if let Some(pct) = delta {
        let color = if pct < 0. { t.danger } else { t.accent };
        ui.row()
            .bg(color.alpha(0.12))
            .rounded(10)
            .px(7)
            .py(2)
            .items_center()
            .children(|ui| {
                ui.text(format!("{pct:+.1}%"))
                    .text_color(color)
                    .text_size(11.5)
                    .font_medium()
                    .tabular_nums(true)
                    .tooltip(format!("较上期 {pct:+.1}%"));
            });
    } else if r.totals.savings_coverage == Coverage::Partial {
        tag(ui, "部分记录", t.dim);
    }
}
fn divider(ui: &mut Ui<'_>, t: Palette) {
    ui.column().w(1).h(38).bg(t.line).children(|_| {});
}
fn stat(ui: &mut Ui<'_>, t: Palette, label: &str, value: Option<impl ToString>, unit: &str) {
    let color = if value.is_some() { t.ink } else { t.dim };
    ui.column().gap(5).children(|ui| {
        ui.text(label).text_size(12.).muted();
        ui.row().items_end().gap(4).children(|ui| {
            ui.text(number(value))
                .text_size(19.)
                .font_weight(FontWeight(650))
                .text_color(color)
                .tabular_nums(true);
            ui.column().pb(2).children(|ui| {
                ui.text(unit).text_size(12.).muted();
            });
        });
    });
}
pub(super) fn summary(ui: &mut Ui<'_>, t: Palette, r: Option<&Report>, today: Option<i128>) {
    let saved = r.and_then(|r| r.totals.net_saved_tokens);
    ui.row().w_fill().gap(20).items_end().children(|ui| {
        ui.column().w_fill().gap(2).children(|ui| {
            ui.row().h(20).gap(8).items_center().children(|ui| {
                ui.text("预估净节省").text_size(12.).muted();
                if let Some(r) = r {
                    change(ui, t, r);
                }
            });
            ui.row().items_end().gap(6).children(|ui| {
                ui.text(number(saved))
                    .text_size(32.)
                    .font_weight(FontWeight(700))
                    .text_color(if saved.is_some() { t.ink } else { t.dim })
                    .tabular_nums(true);
                ui.column().pb(7).children(|ui| {
                    ui.text("Token").text_size(13.).muted();
                });
            });
        });
        divider(ui, t);
        stat(ui, t, "今日净节省", r.and(today), "Token");
        divider(ui, t);
        stat(
            ui,
            t,
            "Olem 调用次数",
            r.and_then(|r| observed(r).calls),
            "次",
        );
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
fn half(ui: &mut Ui<'_>, t: Palette, width: Option<f32>, content: impl FnOnce(&mut Ui<'_>)) {
    let column = match width {
        Some(w) => ui.column().w(w).h_fill(),
        None => ui.column().fill(),
    };
    column
        .p(20)
        .gap(12)
        .rounded(12)
        .bg(t.card)
        .border(1, t.line)
        .shadow(12, 2, t.shadow)
        .children(content);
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
    ui.column().w_fill().gap(0).children(|ui| {
        for (label, bytes, sign) in rows {
            ui.row()
                .w_fill()
                .h(27)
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
            .h(54)
            .px(20)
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
            .h(34)
            .px(20)
            .gap(12)
            .items_center()
            .bg(t.nav.alpha(0.6))
            .children(|ui| {
                ui.text("工具").w_fill().text_size(12.).muted();
                ui.text("调用次数")
                    .w(call_w)
                    .text_align(Align::End)
                    .text_size(12.)
                    .muted();
                ui.text("预估净节省 Token")
                    .w(saved_w)
                    .text_align(Align::End)
                    .text_size(12.)
                    .muted();
            });
        let total = r.tools.iter().filter_map(|tool| tool.calls).sum::<usize>();
        ui.column().w_fill().px(20).pb(6).gap(0).children(|ui| {
            if r.tools.is_empty() {
                ui.row().w_fill().h(46).items_center().children(|ui| {
                    note(ui, "此期间没有可统计的工具调用。");
                });
            }
            for (i, tool) in r.tools.iter().enumerate() {
                let (icon, color, help) = tool_icon(&tool.name, t);
                if i > 0 {
                    ui.separator();
                }
                ui.row()
                    .w_fill()
                    .h(46)
                    .items_center()
                    .gap(12)
                    .children(|ui| {
                        ui.row().w_fill().gap(10).items_center().children(|ui| {
                            icon_box(ui, icon, color, 30.);
                            ui.text(tool_label(&tool.name))
                                .font_semibold()
                                .truncate()
                                .tooltip(help);
                            ui.text(help).muted().text_size(12.);
                        });
                        ui.row().w(call_w).items_center().gap(8).children(|ui| {
                            ui.canvas(Sizing::FILL, 6.)
                                .aria_label("调用占比")
                                .paint(|p| {
                                    let (w, h) = p.size();
                                    p.rounded(cpui::Rect::new(0., 0., w, h), 3., t.nav);
                                    if let Some(n) = tool.calls
                                        && n > 0
                                    {
                                        p.rounded(
                                            cpui::Rect::new(0., 0., w * n as f32 / total as f32, h),
                                            3.,
                                            color,
                                        );
                                    }
                                });
                            let detail = tool
                                .by_host
                                .iter()
                                .map(|(id, n)| format!("{}  {n}", host(id)))
                                .collect::<Vec<_>>()
                                .join("\n");
                            ui.text(number(tool.calls))
                                .w(60)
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
        card(ui, t, |ui| {
            ui.row()
                .w_fill()
                .h(28)
                .gap(6)
                .items_center()
                .children(|ui| {
                    heading(ui, "净节省趋势");
                    estimate_tip(ui);
                    ui.spacer();
                    ui.text(range).text_size(12.).muted().tabular_nums(true);
                });
            summary(ui, t, Some(r), self.today);
            charts::trend(ui, t, r, &r.daily, t.green, 200.);
        });
        let calls = observed(r);
        let left = ((width - 14.) / 2.).floor();
        ui.row().w_fill().h(282).gap(14).children(|ui| {
            half(ui, t, Some(left), |ui| {
                ui.row().w_fill().h(26).items_center().children(|ui| {
                    heading(ui, "宿主调用占比");
                });
                ui.row()
                    .w_fill()
                    .h_fill()
                    .gap(12)
                    .items_center()
                    .children(|ui| {
                        charts::donut(
                            ui,
                            t,
                            &calls,
                            ((left - 40.) * 0.4).clamp(92., 130.).min(left - 202.),
                        );
                    });
            });
            half(ui, t, None, |ui| ledger(ui, t, r.totals.local.as_ref()));
        });
        card_flush(ui, t, |ui| self.tools(ui, t, r, width));
    }
}
