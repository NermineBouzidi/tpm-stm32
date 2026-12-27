# TPM-like system on STM32 (NUCLEO-G070RB)

Embedded Security mini-project, 3ING ISEOC.

**Team:** Nermine BOUZIDI, Nourhen KHELIFI

A small "Trusted Platform Module" built on an STM32G070RB microcontroller. It is made of two programs:

- a **bootloader** that checks the application is genuine and launches it;
- a **user application** that offers cryptographic services (SHA-2 and AES-GCM) through a UART shell.

---

## 1. System overview and architecture

```
 Reset
   |
   v
+----------------------+   B1 held at reset      +---------------------------+
|     BOOTLOADER       | ----------------------> | Configuration shell       |
| clock, version log,  |                         | read / write / erase flash|
| option bytes status  | <---------------------- | option bytes, fwupdate    |
|                      |      "boot" command     +---------------------------+
| verify ECDSA         |
| signature of the app |
+----------+-----------+
           | signature valid
           v
+----------------------+
|     APPLICATION      |
| LED heartbeat        |
| UART shell           |
| SHA-256 / SHA-224    |
| AES-GCM enc / dec    |
+----------------------+
```

- **Hardware:** NUCLEO-G070RB (Cortex-M0+, 128 KB flash, 36 KB RAM, no hardware RNG, no hardware AES).
- **Crypto library:** X-CUBE-CRYPTOLIB V5.0.0 (STM32 Cryptographic Library, `cmox_*` API), copied manually into each project under `Middlewares/ST/STM32_Cryptographic` (it cannot be installed through the CubeMX package manager).
- **Tools:** STM32CubeIDE 1.19, Python 3 (`pyserial`, `cryptography`) for the PC tools.
- **Serial port:** USART2 (ST-LINK virtual COM port), 115200 baud, 8N1.

## 2. Flash layout

| Pages | Address | Size | Content |
|---|---|---|---|
| 0 to 23 | `0x08000000` | 48 KB | Bootloader |
| 24 to 61 | `0x0800C000` | 76 KB | Application |
| 62 | `0x0801F000` | 2 KB | Signature block (size + ECDSA signature, 72 bytes) |
| 63 | `0x0801F800` | 2 KB | AES key (in its own page, section `.aes_key`) |

The linker scripts enforce these limits: the bootloader cannot exceed 48 KB and the application cannot exceed 76 KB, so neither can overwrite the signature page or the AES key.

**Signature block format** (page 62): `size (uint32 LE)`, `reserved (uint32)`, `signature (64 bytes, r || s)`.

## 3. Features

### Bootloader

| Feature | Status |
|---|---|
| Initialise and configure the system clock (64 MHz through the PLL) | Done |
| Log the system version over UART | Done |
| Jump to the application (stack pointer sanity check, peripherals de-initialised) | Done |
| Authenticate and verify the application (SHA-256 + ECDSA P-256, public key stored in the bootloader) | Done |
| Verify the security option bytes (RDP and WRP status printed at every boot) | Done |
| Firmware update over UART (CRC32 check, then signature check) | Done |
| Configuration shell entered by holding **B1** during reset: read, write, erase flash; show and change option bytes | Done |

If the signature is missing or invalid, the bootloader **refuses to jump** and stays in the configuration shell.

### Application

| Feature | Status |
|---|---|
| LED heartbeat (LD4 blinks every 100 ms) | Done |
| UART shell giving access to the crypto service | Done |
| Hashing: SHA-256 and SHA-224 | Done |
| AES-GCM encryption / decryption, key stored in STM32 flash | Done |
| Digital signature verification, public key stored inside the STM32 | Done (in the bootloader, for the application image) |
| True random number generation | **Not possible**: the STM32G070 has no hardware RNG |
| MPU isolation of the crypto service (the shell runs unprivileged, the AES key page is locked, crypto is reached only through an `SVC` call) | Done |

## 4. How to use the system

### 4.1 Application shell

Open a serial terminal (115200, 8N1) and reset the board:

```
[SIG] application signature: OK (33436 bytes)
Jumping to application...
Application v1.0 started
Type help
>
```

| Command | Description |
|---|---|
| `help` | List the commands |
| `version` | Application version |
| `uptime` | Time since boot in ms |
| `sha256 <text>` | SHA-256 of the text |
| `sha224 <text>` | SHA-224 of the text |
| `aesenc <text>` | AES-GCM encryption, max 32 characters. Output: `nonce (12 bytes) \| ciphertext \| tag (16 bytes)` in hex |
| `aesdec <hex>` | AES-GCM decryption of the output of `aesenc`. Prints `Authentication failed` if the data was modified |
| `readkey` | Attack demonstration: the shell tries to read the AES key directly. The MPU blocks it and the board resets |

### 4.2 Bootloader configuration shell

Hold **B1**, press and release **RESET**, keep holding B1 until the shell prompt appears.

| Command | Description |
|---|---|
| `help` | List the commands |
| `read <addr> <len>` | Dump flash (max 256 bytes), e.g. `read 0x0800C000 32` |
| `erase <page>` | Erase one 2 KB page, pages 24 to 63 only |
| `write <addr> <hex>` | Program flash (address and length multiples of 8, max 64 bytes) |
| `ob` | Show RDP and write-protection status |
| `ob wrp on` / `ob wrp off` | Write-protect / unprotect the bootloader pages 0 to 23 (the board resets) |
| `fwupdate <size>` | Receive a new application (used by `tools/fw_update.py`) |
| `boot` | Leave the shell and start the application (only if its signature is valid) |

The bootloader pages (0 to 23) are refused by `erase` and `write`, so the shell cannot damage the bootloader.

### 4.3 Updating the application over UART

1. Build the application in STM32CubeIDE. A post-build step creates `application/Debug/application_app.bin` (the AES key section is removed so an update never touches the key).
2. Sign it:
   ```
   py tools\sign_app.py application\Debug\application_app.bin
   ```
3. Put the board in the bootloader shell (B1 + RESET) and **close any terminal using the COM port**.
4. Send it:
   ```
   py tools\fw_update.py COM3 application\Debug\application_app.bin
   ```
5. Expected end of the output:
   ```
   board: [SIG] application signature: OK (... bytes)
   board: UPDATE OK (... bytes, crc ........)
   ```

Every rebuild of the application needs a new signature.

### 4.4 Building from source

1. Open `bootloader/` and `application/` as STM32CubeIDE projects.
2. Both projects use the library in `Middlewares/ST/STM32_Cryptographic` (include path `../Middlewares/ST/STM32_Cryptographic/include`, library `STM32Cryptographic_CM0_CM0PLUS`).
3. Flash the bootloader with CubeIDE (Run). The application is then installed with `fw_update.py` as above.

## 5. Keys used for testing

> These keys are for this school project only. A real product would never publish its private key.

**AES-128 key** (stored in flash page 63, `0x0801F800`):

```
2b7e151628aed2a6abf7158809cf4f3c
```

**ECDSA P-256 key pair** (application signature):

- Private key: `keys/private_key.pem` (used only on the PC by `tools/sign_app.py`)
- Public key: `keys/public_key.h` (compiled into the bootloader, 64 bytes `Qx || Qy`)

To use other keys, run `py tools\gen_keys.py` after deleting `keys/private_key.pem`, then rebuild the bootloader and sign the application again.

## 6. Demonstration

Test vectors you can check on the board:

| Command | Expected output |
|---|---|
| `sha256 abc` | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| `sha224 abc` | `23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7` |
| `aesenc hello` then `aesdec <hex>` | prints `hello` |
| `aesdec` with one hex character changed | `Authentication failed: data was modified or wrong key` |

AES-GCM can also be checked on a PC (the output of `aesenc` is `nonce \| ciphertext \| tag`):

```python
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
blob = bytes.fromhex(input("hex from the board: "))
print(AESGCM(key).decrypt(blob[:12], blob[12:], b"TPM"))
```

Screenshots / video of the working system:

- _Boot log with signature OK and jump to the application_
- _SHA-256, SHA-224, AES encrypt and decrypt in the shell_
- _Tampered AES data rejected_
- _Firmware update with `fw_update.py`_
- _Corrupted signature: `UPDATE REJECTED`, and the bootloader refusing to start the application_
- _Write protection: CubeIDE failing to flash the locked bootloader_
- _MPU: `readkey` before and after the MPU is enabled_

## 7. Security design notes and limitations

- **Application authentication:** the bootloader hashes the whole application image (SHA-256) and verifies the ECDSA P-256 signature with the public key it contains. The private key never leaves the PC. A modified application cannot start.
- **Bootloader protection:** `ob wrp on` write-protects pages 0 to 23 through the option bytes, so even a faulty or malicious update cannot replace the bootloader.
- **Read protection (RDP):** the bootloader reports the RDP level at every boot. It is not enabled from software on purpose: going back from level 1 to level 0 erases the whole flash (including the AES key and the application), and level 2 is permanent. It can be enabled with STM32CubeProgrammer.
- **AES nonce:** the STM32G070 has no hardware RNG, so the 12-byte GCM nonce is built from the uptime, a counter and the chip's unique ID. It differs for every command but is not random. A product would need a true random source.
- **AES key in flash:** the key sits in its own flash page, in clear text. With RDP level 0, a debugger can read it.
- **MPU isolation:** the application is split in two privilege levels.
  - The **crypto service** (SHA-2, AES-GCM, the key) runs **privileged**, inside the `SVC` exception handler.
  - The **shell and LED heartbeat** run **unprivileged**. After start-up, `drop_privilege()` sets `CONTROL.nPRIV`, and an unprivileged program cannot undo it.
  - The shell reaches the crypto only through `svc 0`. The service checks that every pointer it receives lies in RAM, copies the request, and writes only to the buffers it was given.
  - MPU regions: flash (read and execute for everybody), RAM and peripherals (read/write, never executable), and a dedicated region on the AES key page `0x0801F800` that is **accessible to privileged code only**.
  - Demonstration: `readkey` makes the unprivileged shell read the key page. The MPU raises a HardFault, the handler prints `access blocked by the MPU` and resets the chip.

## 8. Not done / possible improvements

- **TRNG:** impossible on this chip (no RNG peripheral). The project sheet lets us choose at least two operations; we implemented SHA-2, AES-GCM and ECDSA verification.
- **MPU isolation is partial by design:** the key page is protected, but the shell and the crypto service share the same RAM, so working buffers are not isolated. The peripheral registers (including the flash controller) are also reachable from the unprivileged shell. Stronger isolation would need separate RAM regions and a restricted peripheral map.
- **RDP:** read protection is left at level 0 on purpose (see section 7).

## 9. Repository structure

```
tpm-stm32/
├── bootloader/      STM32CubeIDE project (bootloader, 48 KB)
├── application/     STM32CubeIDE project (crypto shell, 76 KB)
├── keys/            test keys (private_key.pem, public_key.h)
├── tools/
│   ├── gen_keys.py      generate the ECDSA P-256 key pair
│   ├── sign_app.py      sign an application .bin (creates the .sig file)
│   └── fw_update.py     firmware update over UART
└── README.md
```

## 10. Recovery

If the bootloader write protection is enabled and you need to reflash the bootloader: enter the configuration shell (B1 + RESET) and type `ob wrp off`. If the board cannot be reached any more: STM32CubeProgrammer, connect in **Under Reset** mode, tab **OB**, clear the write protection, or run a **full chip erase** (possible because RDP is level 0).