"""Read only URL and label columns of the public PhreshPhish test split."""
import io
import time

import pandas as pd
import pyarrow.parquet as pq
import requests

from src.utils.config import DATA_RAW_DIR

REVISION = "eca603e0ecd4f698f8d4d226c088659e72681239"
DEST = DATA_RAW_DIR / "phresh-test.csv"


def read_range(url, interval):
    for attempt in range(3):
        try:
            with requests.get(url, headers={"Range": "bytes=" + interval},
                              timeout=35, stream=True) as response:
                if response.status_code != 206:
                    raise IOError(f"Expected partial data, got {response.status_code}")
                return response.content
        except OSError:
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def shard(index, split="test"):
    url = (f"https://huggingface.co/datasets/phreshphish/phreshphish/resolve/{REVISION}"
           f"/data/{split}-{index:03}.parquet")
    meta = pq.read_metadata(io.BytesIO(read_range(url, "-65536")))
    if meta.num_row_groups != 1:
        raise ValueError("Unexpected parquet layout")
    group = meta.row_group(0)
    first, last = group.column(1), group.column(2)
    if (first.path_in_schema, last.path_in_schema) != ("url", "label"):
        raise ValueError("Unexpected columns")
    start = first.dictionary_page_offset
    end = last.dictionary_page_offset + last.total_compressed_size
    data = read_range(url, f"{start}-{end - 1}")
    if len(data) != end - start:
        raise IOError("Truncated shard")
    source = io.BytesIO(bytes(start) + data)
    return pq.ParquetFile(source, metadata=meta).read(columns=["url", "label"]).to_pandas()


if __name__ == "__main__":
    frame = pd.concat(shard(i) for i in range(21))
    if len(frame) != 168060 or set(frame.label) != {"phish", "benign"}:
        raise ValueError("Unexpected test snapshot")
    frame.to_csv(DEST, index=False, lineterminator="\n")
