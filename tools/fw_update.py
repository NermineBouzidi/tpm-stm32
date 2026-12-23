import sys
import zlib
import serial   # pip install pyserial
import time

if len(sys.argv) != 3:
    sys.exit("usage: python fw_update.py <COMx> <application.bin>")

port, path = sys.argv[1], sys.argv[2]
data = open(path, "rb").read()
size = len(data)
crc = zlib.crc32(data) & 0xFFFFFFFF
CHUNK = 64
padded = data + b"\xff" * ((-size) % CHUNK)

ser = serial.Serial(port, 115200, timeout=10)
ser.reset_input_buffer()

# The bootloader reads a line ending with \r; do not send \n
for ch in f"fwupdate {size}\r":
    ser.write(ch.encode())
    time.sleep(0.01)          # 10 ms between characters: the board echoes each one
    
while True:
    line = ser.readline().decode(errors="ignore").strip()
    if not line:
        sys.exit("No answer: is the board in the bootloader config shell (B1 held at reset)?")
    print("board:", line)
    if "READY" in line:
        break
    if "Bad size" in line or "failed" in line:
        sys.exit(1)

total = len(padded) // CHUNK
for n, i in enumerate(range(0, len(padded), CHUNK), 1):
    ser.write(padded[i:i + CHUNK])
    if ser.read(1) != b"K":
        sys.exit("\nNo acknowledgment from the board")
    print(f"\rsending {n}/{total}", end="", flush=True)

ser.write(crc.to_bytes(4, "little"))
print()
print("board:", ser.readline().decode(errors="ignore").strip())