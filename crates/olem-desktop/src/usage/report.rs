use super::*;

#[derive(Clone, Copy)]
struct Period {
    start: NaiveDate,
    end: NaiveDate,
}

impl Period {
    fn days(self) -> std::ops::RangeInclusive<NaiveDate> {
        self.start..=self.end
    }

    fn previous(self) -> Option<Self> {
        let count = (self.end - self.start).num_days() as u64 + 1;
        Some(Self {
            start: self.start.checked_sub_days(Days::new(count))?,
            end: self.start.pred_opt()?,
        })
    }
}

impl Snapshot {
    pub fn report(&self, range: DateRange) -> Result<Report> {
        let today = chrono::Local::now().date_naive();
        let first = self
            .projects
            .values()
            .filter_map(|p| p.days.keys().next())
            .chain(self.hosts.values().filter_map(|h| h.days.first()))
            .copied()
            .min()
            .unwrap_or(today)
            .min(today);
        let (start, end) = range.bounds(first, today)?;
        let period = Period { start, end };
        let previous = (range != DateRange::All)
            .then(|| period.previous())
            .flatten();
        let mut global = BTreeMap::<NaiveDate, Bucket>::new();
        let mut projects = Vec::new();
        for p in self.projects.values() {
            for (&day, bucket) in p.days.range(previous.map_or(start, |p| p.start)..=end) {
                global.entry(day).or_default().merge(bucket)?;
            }
            let scope = std::slice::from_ref(&p);
            let totals = self.totals(&p.days, scope, period)?;
            let prior = self.comparison(&p.days, scope, previous, &totals)?;
            projects.push(Project {
                worktree_id: p.id.clone(),
                repo_id: p.repo.clone(),
                worktree_root: p.path.clone(),
                online: p.online,
                totals,
                previous: prior,
                daily: self.series(&p.days, scope, period)?,
            });
        }
        projects.sort_by(|a, b| a.worktree_root.cmp(&b.worktree_root));
        for host in self.hosts.values() {
            for &day in host.days.range(period.days()) {
                global.entry(day).or_default();
            }
        }
        let scope: Vec<_> = self.projects.values().collect();
        let totals = self.totals(&global, &scope, period)?;
        let previous = self.comparison(&global, &scope, previous, &totals)?;
        let daily = self.series(&global, &scope, period)?;
        let mut hosts = Vec::new();
        let unassigned = |h: &HostData| {
            h.unassigned
                .range(period.days())
                .map(|(_, n)| *n)
                .sum::<usize>()
        };
        let observed =
            totals.calls.unwrap_or_default() + self.hosts.values().map(unassigned).sum::<usize>();
        for (name, host) in &self.hosts {
            let coverage = host.coverage(period);
            let extra = unassigned(host);
            let calls = match totals.by_host.get(name) {
                Some(n) => Some(n + extra),
                None => (extra > 0).then_some(extra),
            };
            let share = calls
                .filter(|_| observed > 0)
                .map(|count| count as f64 / observed as f64);
            let status = &host.status;
            hosts.push(HostUsage {
                host: name.clone(),
                unassigned: extra,
                calls,
                share,
                coverage,
                files_read: status.files_read,
                files_unavailable: status.files_unavailable,
                malformed: status.malformed,
                missing_timestamp: status.missing_timestamp,
                missing_workspace: status.missing_workspace,
            });
        }
        let tools = self.tool_usage(period, &totals, observed)?;
        Ok(Report {
            tools,
            start,
            end,
            totals,
            previous,
            daily,
            projects,
            hosts,
            issues: self.issues.clone(),
        })
    }

    fn tool_usage(
        &self,
        period: Period,
        totals: &Totals,
        observed: usize,
    ) -> Result<Vec<ToolUsage>> {
        let mut calls: BTreeMap<String, BTreeMap<String, usize>> = olem_cli::statistics::MCP_TOOLS
            .into_iter()
            .map(|name| (name.to_owned(), BTreeMap::new()))
            .collect();
        let mut classified = 0;
        for (host, data) in &self.hosts {
            for (_, counts) in data.tool_calls.range(period.days()) {
                for (tool, n) in counts {
                    *calls
                        .entry(tool.clone())
                        .or_default()
                        .entry(host.clone())
                        .or_default() += n;
                    classified += n;
                }
            }
        }
        // 旧历史可能只保留按宿主的次数。只在无法重读原会话时单列。
        if observed > classified {
            calls.entry("unknown".into()).or_default();
        }
        let mut savings = BTreeMap::<String, BTreeMap<String, ToolTelemetryTotals>>::new();
        if let Some(local) = &totals.local {
            for (name, values) in &local.by_tool {
                let tool = match name.as_str() {
                    olem_store::SPILL_READ_TOOL => "olem_explore".to_owned(),
                    "explore" | "verify" | "apply" | "impact" | "exec" | "code_mode" => {
                        format!("olem_{name}")
                    }
                    _ => name.clone(),
                };
                calls.entry(tool.clone()).or_default();
                savings
                    .entry(tool)
                    .or_default()
                    .insert(name.clone(), values.clone());
            }
        }
        let mut tools = Vec::new();
        for (name, by_host) in calls {
            let bytes = savings
                .remove(&name)
                .map(|group| local_totals(group, None).map(|v| v.net_saved_bytes))
                .transpose()?;
            let count = if name == "unknown" {
                Some(observed - classified)
            } else if !by_host.is_empty()
                || (observed == classified && totals.calls_coverage == Coverage::Complete)
            {
                Some(by_host.values().sum())
            } else {
                None
            };
            tools.push(ToolUsage {
                name,
                calls: count,
                net_saved_bytes: bytes,
                net_saved_tokens: bytes.map(net_saved_tokens),
                by_host,
            });
        }
        tools.sort_by(|a, b| {
            b.calls
                .cmp(&a.calls)
                .then_with(|| b.net_saved_tokens.cmp(&a.net_saved_tokens))
        });
        Ok(tools)
    }

    fn series(
        &self,
        days: &BTreeMap<NaiveDate, Bucket>,
        scope: &[&ProjectData],
        period: Period,
    ) -> Result<Vec<Day>> {
        let mut dates: std::collections::BTreeSet<_> =
            days.range(period.days()).map(|(&date, _)| date).collect();
        // 只有每个工作树都在连续记录时，才可以把空白日期显示为零。
        if !scope.is_empty()
            && scope
                .iter()
                .all(|p| p.complete_from.is_some() && p.through.is_some())
        {
            let start = scope
                .iter()
                .filter_map(|p| p.complete_from)
                .max()
                .unwrap()
                .max(period.start);
            let end = scope
                .iter()
                .filter_map(|p| p.through)
                .min()
                .unwrap()
                .min(period.end);
            dates.extend(
                start
                    .iter_days()
                    .take_while(|d| *d <= end)
                    .filter(|date| !self.cleared.iter().any(|(a, b)| a <= date && date <= b)),
            );
        }
        dates
            .into_iter()
            .map(|date| {
                let period = Period {
                    start: date,
                    end: date,
                };
                let totals =
                    self.finish(days.get(&date).cloned().unwrap_or_default(), scope, period)?;
                Ok(Day { date, totals })
            })
            .collect()
    }

    fn totals(
        &self,
        days: &BTreeMap<NaiveDate, Bucket>,
        scope: &[&ProjectData],
        period: Period,
    ) -> Result<Totals> {
        let mut bucket = Bucket::default();
        for (_, data) in days.range(period.days()) {
            bucket.merge(data)?;
        }
        self.finish(bucket, scope, period)
    }

    fn finish(&self, bucket: Bucket, scope: &[&ProjectData], period: Period) -> Result<Totals> {
        let cleared = self
            .cleared
            .iter()
            .any(|&(a, b)| a <= period.end && b >= period.start);
        let full = !cleared
            && !scope.is_empty()
            && scope.iter().all(|p| {
                p.complete_from.is_some_and(|start| start <= period.start)
                    && p.through.is_some_and(|end| end >= period.end)
            });
        let savings_coverage = if full {
            Coverage::Complete
        } else if bucket.tools.is_empty() {
            Coverage::Missing
        } else {
            Coverage::Partial
        };
        let local = (savings_coverage != Coverage::Missing)
            .then(|| local_totals(bucket.tools, None))
            .transpose()?;
        let net_saved_tokens = local.as_ref().map(|l| net_saved_tokens(l.net_saved_bytes));
        let mut calls_coverage = Coverage::Missing;
        let mut by_host = bucket.calls;
        for (name, host) in &self.hosts {
            let coverage = host.coverage(period);
            if coverage != Coverage::Missing {
                if coverage == Coverage::Complete && !scope.is_empty() {
                    by_host.entry(name.clone()).or_default();
                }
                calls_coverage = match (calls_coverage, coverage) {
                    (Coverage::Partial, _) | (_, Coverage::Partial) => Coverage::Partial,
                    _ => Coverage::Complete,
                };
            }
        }
        if calls_coverage == Coverage::Complete
            && (cleared || self.hosts.values().any(|h| h.status.files_unavailable > 0))
        {
            calls_coverage = Coverage::Partial;
        }
        // A partial log with no attributable requests cannot establish a zero.
        let calls = (!by_host.is_empty()).then(|| by_host.values().sum());
        if calls.is_none() {
            calls_coverage = Coverage::Missing;
        }
        Ok(Totals {
            local,
            net_saved_tokens,
            savings_coverage,
            calls,
            by_host,
            calls_coverage,
        })
    }

    fn comparison(
        &self,
        days: &BTreeMap<NaiveDate, Bucket>,
        scope: &[&ProjectData],
        previous: Option<Period>,
        now: &Totals,
    ) -> Result<Option<Totals>> {
        let Some(period) = previous else {
            return Ok(None);
        };
        let mut prior = self.totals(days, scope, period)?;
        if prior.savings_coverage != Coverage::Complete
            || now.savings_coverage != Coverage::Complete
        {
            prior.local = None;
            prior.net_saved_tokens = None;
            prior.savings_coverage = Coverage::Missing;
        }
        if prior.calls_coverage != Coverage::Complete
            || now.calls_coverage != Coverage::Complete
            || !prior.by_host.keys().eq(now.by_host.keys())
        {
            prior.calls = None;
            prior.by_host.clear();
            prior.calls_coverage = Coverage::Missing;
        }
        Ok((prior.local.is_some() || prior.calls.is_some()).then_some(prior))
    }
}

impl Bucket {
    fn merge(&mut self, other: &Self) -> Result<()> {
        for (tool, data) in &other.tools {
            self.tools.entry(tool.clone()).or_default().add(data)?;
        }
        for (host, calls) in &other.calls {
            *self.calls.entry(host.clone()).or_default() += calls;
        }
        Ok(())
    }
}

impl HostData {
    fn coverage(&self, period: Period) -> Coverage {
        let observed = self.days.range(period.days()).count();
        if observed == 0 {
            return Coverage::Missing;
        }
        let status = &self.status;
        if observed as i64 != (period.end - period.start).num_days() + 1
            || status.files_unavailable > 0
            || status.malformed > 0
            || status.missing_timestamp > 0
            || status.missing_workspace > 0
        {
            Coverage::Partial
        } else {
            Coverage::Complete
        }
    }
}
