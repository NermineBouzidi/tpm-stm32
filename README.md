\# TPM-like system on STM32 (NUCLEO-G070RB)



Embedded Security mini-project - 3ING ISEOC



\## Structure



\- `bootloader/`  : launches the application

\- `application/` : cryptographic services



\## Overview



The bootloader initializes the board and jumps to the application at its configured memory address. The application provides the cryptographic services of the TPM-like system.

