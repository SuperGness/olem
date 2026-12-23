use crate::statistics::decode_arguments;
use ruzstd::decoding::{FrameDecoder, StreamingDecoder};
use serde_json::Value;
use std::io::{self, BufRead, BufReader, Read};

// DSH 在同一会话文件中追加多个 zstd 帧。让上层 JSONL 读取器跨帧拼接行。
struct Frames<R: BufRead>(Option<StreamingDecoder<R, FrameDecoder>>);

pub fn dsh_frames(reader: impl Read) -> io::Result<impl Read> {
    let decoder = StreamingDecoder::new(BufReader::new(reader)).map_err(io::Error::other)?;
    Ok(Frames(Some(decoder)))
}

impl<R: BufRead> Read for Frames<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while let Some(current) = &mut self.0 {
            let n = current.read(buf)?;
            if n > 0 || buf.is_empty() || current.get_mut().fill_buf()?.is_empty() {
                return Ok(n);
            }
            let (reader, decoder) = self.0.take().unwrap().into_parts();
            self.0 = Some(
                StreamingDecoder::new_with_decoder(reader, decoder).map_err(io::Error::other)?,
            );
        }
        Ok(0)
    }
}

pub(super) fn requests(
    event: &Value,
    mut visit: impl FnMut(&Value, &str, &Value),
) -> serde_json::Result<()> {
    let data = &event["data"];
    if event["type"] == "tool/call"
        && let Some(name) = data["name"].as_str()
    {
        let args = decode_arguments(&data["arguments"])?;
        visit(&data["callId"], name, &args);
    }
    Ok(())
}
