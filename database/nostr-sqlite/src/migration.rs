use std::cmp::Ordering;

use rusqlite::Transaction;

use crate::error::{MigrationError, StoreError};

const DB_VERSION: i64 = 3;

pub(super) fn run(tx: &Transaction<'_>) -> Result<(), StoreError> {
    // Get the current version
    let mut curr_version: i64 = curr_db_version(tx)?;

    match curr_version.cmp(&DB_VERSION) {
        Ordering::Less => {
            if curr_version == 0 {
                curr_version = mig_init(tx)?;
            }

            if curr_version == 1 {
                curr_version = mig_1_to_2(tx)?;
            }

            if curr_version == 2 {
                curr_version = mig_2_to_3(tx)?;
            }

            let _ = curr_version;
        }
        Ordering::Equal => {}
        Ordering::Greater => {
            return Err(MigrationError::NewerVersion {
                current: curr_version,
                supported: DB_VERSION,
            }
            .into());
        }
    }

    Ok(())
}

fn curr_db_version(tx: &Transaction<'_>) -> Result<i64, StoreError> {
    let version: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    Ok(version)
}

fn set_db_version(tx: &Transaction<'_>, version: i64) -> Result<(), StoreError> {
    tx.pragma_update(None, "user_version", version)?;
    Ok(())
}

fn mig_init(tx: &Transaction<'_>) -> Result<i64, StoreError> {
    tx.execute_batch(include_str!("../migrations/001_init.sql"))?;
    set_db_version(tx, 1)?;
    Ok(1)
}

fn mig_1_to_2(tx: &Transaction<'_>) -> Result<i64, StoreError> {
    tx.execute_batch(include_str!("../migrations/002_vanished_public_keys.sql"))?;
    set_db_version(tx, 2)?;
    Ok(2)
}

fn mig_2_to_3(tx: &Transaction<'_>) -> Result<i64, StoreError> {
    tx.execute_batch(include_str!("../migrations/003_event_expiration.sql"))?;
    set_db_version(tx, 3)?;
    Ok(3)
}
