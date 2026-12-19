//! Borrowed protobuf fields used by SCIP indexes and Antigravity usage records.
use anyhow::{Context, Result, bail, ensure};

pub fn read_varint(input: &mut &[u8]) -> Result<u64> {
    let mut value = 0;
    let mut shift = 0;
    loop {
        let byte = input
            .split_off_first()
            .context("truncated protobuf varint")?;
        ensure!(shift < 63 || *byte <= 1, "protobuf varint exceeds 64 bits");
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
    }
}

pub enum Field<'a> {
    Number(u64),
    Bytes(&'a [u8]),
    Fixed,
}

use Field::{Bytes, Number};

pub fn read_field<'a>(input: &mut &'a [u8]) -> Result<(u64, Field<'a>)> {
    let tag = read_varint(input)?;
    let id = tag >> 3;
    ensure!((1..1 << 29).contains(&id), "invalid protobuf field {id}");
    let value = match tag & 7 {
        0 => Number(read_varint(input)?),
        2 => {
            let len = usize::try_from(read_varint(input)?)?;
            let remaining = input.len();
            Bytes(input.split_off(..len).with_context(|| {
                format!("field {id} needs {len} bytes, only {remaining} remain")
            })?)
        }
        wire @ (1 | 5) => {
            let len = if wire == 1 { 8 } else { 4 };
            input
                .split_off(..len)
                .context("truncated fixed-width field")?;
            Field::Fixed
        }
        wire => bail!("unsupported wire type {wire} for field {id}"),
    };
    Ok((id, value))
}
