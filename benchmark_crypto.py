"""Measure the new per-file key helper, including key creation and key I/O."""
import csv
import os
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter
from uuid import uuid4
from file_crypto import encrypt_file_bytes, decrypt_file_bytes


SIZES=[('1 KiB',1024),('100 KiB',102400),('1 MiB',1048576),('5 MiB',5242880),('10 MiB',10485760)]

def main():
    rows=[]
    with TemporaryDirectory() as temp:
        key=Path(temp)/'unused-legacy-key.bin'
        for label,size in [('1 KiB',1024),('100 KiB',102400),('1 MiB',1048576),('5 MiB',5242880),('10 MiB',10485760)]:
            data=os.urandom(size);enc=[];dec=[]
            for _ in range(5):
                name=uuid4().hex+'.bin';start=perf_counter()
                encrypted=encrypt_file_bytes(data,name,key);enc.append((perf_counter()-start)*1000)
                start=perf_counter();recovered=decrypt_file_bytes(encrypted,name,key);dec.append((perf_counter()-start)*1000)
                assert recovered==data
            row={'size':label,'encrypt_with_key_creation_ms':round(median(enc),3),'decrypt_ms':round(median(dec),3),'overhead_bytes':len(encrypted)-size}
            rows.append(row);print(row)
    output=Path('benchmark_results');output.mkdir(exist_ok=True)
    with (output/'per_file_keys.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=rows[0].keys());writer.writeheader();writer.writerows(rows)

if __name__=='__main__':main()
