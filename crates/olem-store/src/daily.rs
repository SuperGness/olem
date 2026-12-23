//! Long-lived counters. No arguments, text, file names or command output are retained.
use super::{TelemetryReader, ToolTelemetryTotals};
use anyhow::Result;
use rusqlite::{Transaction, params};

#[derive(Debug)]
pub struct DailyTelemetry {
    /// First local day with continuous collection, excluding the day of migration.
    pub complete_from: Option<String>,
    /// Legacy counters are incremental. Persist this cursor with the imported rows.
    pub legacy_cursor: i64,
    pub rows: Vec<DailyToolTotals>,
}

#[derive(Debug)]
pub struct DailyToolTotals {
    pub day: String,
    pub tool: String,
    pub totals: ToolTelemetryTotals,
    pub first_id: i64,
    /// A v7 migration that overlapped the cursor. Replace the old total with
    /// this snapshot if both start at the same event, even after raw retention.
    /// Otherwise only the unseen tail in `totals` can safely be added.
    pub backfill: Option<ToolTelemetryTotals>,
    /// Rows from before installation of the trigger only cover retained events.
    pub legacy: bool,
}

// The same query serves the migration and read-only scans of older repositories.
// Clamp old negative counters individually, as in read_telemetry.
const RETAINED: &str = "SELECT worktree_id, date(ts_ms/1000,'unixepoch','localtime') AS day,
    tool, 1, MIN(id), MAX(id), COUNT(*), SUM(saved), SUM(raw), SUM(folded),
    SUM(MAX(raw-folded,0)), SUM(MAX(folded-raw,0)), SUM(folded>raw), SUM(redactions)
    FROM (SELECT id, worktree_id, ts_ms, tool, MAX(saved_read_bytes,0) AS saved,
          MAX(raw_bytes,0) AS raw, MAX(folded_bytes,0) AS folded,
          MAX(redaction_count,0) AS redactions FROM telemetry_events
          WHERE id > ?1 AND id <= ?2 AND (?3 IS NULL OR worktree_id = ?3))
    GROUP BY worktree_id, day, tool";

pub(super) fn install(tx: &Transaction<'_>) -> Result<()> {
    // Distinguish the backfill from live buckets. A desktop that already imported
    // part of the old log can carry its cursor across the first v7 open.
    tx.execute_batch(
        "CREATE TABLE telemetry_daily (
            worktree_id TEXT NOT NULL, day TEXT NOT NULL, tool TEXT NOT NULL,
            legacy INTEGER NOT NULL, first_id INTEGER NOT NULL, last_id INTEGER NOT NULL,
            events INTEGER NOT NULL, saved INTEGER NOT NULL, raw INTEGER NOT NULL,
            folded INTEGER NOT NULL, log_saved INTEGER NOT NULL, expanded INTEGER NOT NULL,
            expansion_count INTEGER NOT NULL, redactions INTEGER NOT NULL,
            PRIMARY KEY(worktree_id,day,tool,legacy)
        ) WITHOUT ROWID;
        CREATE TABLE telemetry_history (complete_from TEXT NOT NULL);
        INSERT INTO telemetry_history VALUES(date('now','localtime','+1 day'));
        CREATE TRIGGER telemetry_daily_insert AFTER INSERT ON telemetry_events BEGIN
            INSERT INTO telemetry_daily VALUES (
                NEW.worktree_id, date(NEW.ts_ms/1000,'unixepoch','localtime'), NEW.tool,
                0, NEW.id, NEW.id, 1, MAX(NEW.saved_read_bytes,0), MAX(NEW.raw_bytes,0),
                MAX(NEW.folded_bytes,0), MAX(MAX(NEW.raw_bytes,0)-MAX(NEW.folded_bytes,0),0),
                MAX(MAX(NEW.folded_bytes,0)-MAX(NEW.raw_bytes,0),0),
                MAX(NEW.folded_bytes,0)>MAX(NEW.raw_bytes,0), MAX(NEW.redaction_count,0)
            ) ON CONFLICT(worktree_id,day,tool,legacy) DO UPDATE SET
                last_id=excluded.last_id, events=events+1, saved=saved+excluded.saved,
                raw=raw+excluded.raw, folded=folded+excluded.folded,
                log_saved=log_saved+excluded.log_saved, expanded=expanded+excluded.expanded,
                expansion_count=expansion_count+excluded.expansion_count,
                redactions=redactions+excluded.redactions;
        END;",
    )?;
    tx.execute(
        &format!("INSERT INTO telemetry_daily {RETAINED}"),
        params![0, i64::MAX, Option::<&str>::None],
    )?;
    Ok(())
}

impl TelemetryReader {
    /// Read one consistent snapshot, without migrating or opening a writer.
    /// Live rows replace previously synced totals. Add legacy rows only once.
    pub fn daily(&self, worktree_id: &str, legacy_cursor: i64) -> Result<DailyTelemetry> {
        let tx = self.0.unchecked_transaction()?;
        let installed: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='telemetry_daily' AND type='table')",
            [],
            |r| r.get(0),
        )?;
        let mut result = DailyTelemetry {
            complete_from: None,
            legacy_cursor,
            rows: Vec::new(),
        };
        if installed {
            result.complete_from = Some(tx.query_row(
                "SELECT complete_from FROM telemetry_history",
                [],
                |r| r.get(0),
            )?);
            let mut query = tx.prepare(
                "SELECT * FROM telemetry_daily WHERE worktree_id=?1 AND (legacy=0 OR last_id>?2)",
            )?;
            let mut rows = query.query(params![worktree_id, legacy_cursor])?;
            let mut overlap = std::collections::BTreeMap::new();
            while let Some(row) = rows.next()? {
                let mut item = result.read(row)?;
                if item.legacy && item.first_id <= legacy_cursor {
                    item.backfill = Some(std::mem::take(&mut item.totals));
                    overlap.insert((item.day.clone(), item.tool.clone()), result.rows.len());
                }
                result.rows.push(item);
            }
            if !overlap.is_empty() {
                let mut query = tx.prepare(RETAINED)?;
                let mut rows =
                    query.query(params![legacy_cursor, result.legacy_cursor, worktree_id])?;
                while let Some(row) = rows.next()? {
                    let item = result.read(row)?;
                    if let Some(&index) = overlap.get(&(item.day, item.tool)) {
                        result.rows[index].totals = item.totals;
                    }
                }
            }
        } else {
            let mut query = tx.prepare(RETAINED)?;
            let mut rows = query.query(params![legacy_cursor, i64::MAX, worktree_id])?;
            while let Some(row) = rows.next()? {
                let item = result.read(row)?;
                result.rows.push(item);
            }
        }
        tx.commit()?;
        Ok(result)
    }
}

impl DailyTelemetry {
    fn read(&mut self, row: &rusqlite::Row<'_>) -> Result<DailyToolTotals> {
        let legacy = row.get(3)?;
        if legacy {
            self.legacy_cursor = self.legacy_cursor.max(row.get(5)?);
        }
        Ok(DailyToolTotals {
            first_id: row.get(4)?,
            backfill: None,
            day: row.get(1)?,
            tool: row.get(2)?,
            legacy,
            totals: ToolTelemetryTotals {
                events: row.get(6)?,
                saved_read_bytes: row.get(7)?,
                raw_bytes: row.get(8)?,
                folded_bytes: row.get(9)?,
                saved_log_bytes: row.get(10)?,
                expanded_log_bytes: row.get(11)?,
                expanded_log_events: row.get(12)?,
                redaction_count: row.get(13)?,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RetentionPolicy, StoreHandle};
    use rusqlite::Connection;

    #[tokio::test]
    async fn daily_survives_retention_reopen_and_rollback() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test.db");
        let store = StoreHandle::open(&path)?;
        store
            .record_telemetry("a", "exec", 7, 9, 3, 0, "private")
            .await?;
        store.record_telemetry_nowait("a", "exec", 0, 3, 8, 2, "private");
        store.record_telemetry("b", "exec", 0, 1, 0, 0, "").await?;
        let db = Connection::open(&path)?;
        db.execute_batch(
            "BEGIN; INSERT INTO telemetry_events(ts_ms,worktree_id,tool) VALUES (0,'a','bad'); ROLLBACK;",
        )?;
        let removed = store
            .maintain_retention(
                RetentionPolicy {
                    max_telemetry_rows: 0,
                    ..Default::default()
                },
                false,
            )
            .await?;
        assert_eq!(removed.telemetry_deleted, 3);
        store.shutdown().await;
        StoreHandle::open(&path)?.shutdown().await;
        let reader = TelemetryReader::open(&path)?;
        let a = reader.daily("a", 0)?;
        assert_eq!(a.rows.len(), 1);
        let totals = &a.rows[0].totals;
        assert_eq!((totals.events, totals.saved_read_bytes), (2, 7));
        assert_eq!((totals.saved_log_bytes, totals.expanded_log_bytes), (6, 5));
        assert_eq!((totals.expanded_log_events, totals.redaction_count), (1, 2));
        assert_eq!(reader.daily("b", 0)?.rows[0].totals.events, 1);
        assert!(reader.totals("a", 0)?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn daily_backfill_crosses_legacy_cursor_only_once() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("legacy.db");
        let db = Connection::open(&path)?;
        db.execute_batch(
            "CREATE TABLE telemetry_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER,
                worktree_id TEXT, tool TEXT, saved_read_bytes INTEGER, raw_bytes INTEGER,
                folded_bytes INTEGER, redaction_count INTEGER, detail TEXT);
             INSERT INTO telemetry_events VALUES(NULL,unixepoch()*1000,'a','tool',5,-3,2,0,'');",
        )?;
        let reader = TelemetryReader::open(&path)?;
        let first = reader.daily("a", 0)?;
        assert!(first.complete_from.is_none());
        assert_eq!(first.rows[0].totals.expanded_log_bytes, 2);
        db.execute_batch(
            "INSERT INTO telemetry_events VALUES(NULL,unixepoch()*1000,'a','tool',8,3,2,0,'');",
        )?;
        let store = StoreHandle::open(&path)?;
        store.record_telemetry("a", "tool", 4, 1, 1, 0, "").await?;
        store.shutdown().await;
        let second = reader.daily("a", first.legacy_cursor)?;
        assert!(second.complete_from.is_some());
        assert_eq!(second.rows.len(), 2);
        assert_eq!(
            second
                .rows
                .iter()
                .map(|r| r.totals.saved_read_bytes)
                .sum::<u64>(),
            12
        );
        assert_eq!(reader.daily("a", second.legacy_cursor)?.rows.len(), 1);
        let all = reader.daily("a", 0)?;
        assert_eq!(
            all.rows
                .iter()
                .map(|r| r.totals.saved_read_bytes)
                .sum::<u64>(),
            17
        );
        Ok(())
    }
}
