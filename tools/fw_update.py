import sys
import time
import zlib
import serial   # py -m pip install pyserial

if len(sys.argv) != 3:
    sys.exit("usage: py tools\\fw_update.py <COMx> <application_app.bin>")

port, path = sys.argv[1], sys.argv[2]
data = open(path, "rb").read()

try:
    sig = open(path + ".sig", "rb").read()
except FileNotFoundError:
    sys.exit("Missing " + path + ".sig : run tools\\sign_app.py first")
if len(sig) != 72:
    sys.exit("The .sig file must be 72 bytes")

size = len(data)
crc = zlib.crc32(data) & 0xFFFFFFFF
CHUNK = 64
padded = data + b"\xff" * ((-size) % CHUNK)

ser = serial.Serial(port, 115200, timeout=10)
ser.reset_input_buffer()

# The bootloader echoes each character it receives: send the command slowly
for ch in f"fwupdate {size}\r":
    ser.write(ch.encode())
    time.sleep(0.01)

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

first = ser.read(1)
if first != b"S":
    print("board:", (first + ser.readline()).decode(errors="ignore").strip())
    sys.exit("The board did not accept the image")

ser.write(sig)

while True:
    line = ser.readline().decode(errors="ignore").strip()
    if not line:
        sys.exit("No final answer from the board")
    print("board:", line)
    if "UPDATE" in line:
        break