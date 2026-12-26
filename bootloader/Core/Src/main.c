/* USER CODE BEGIN Header */
/**
  ******************************************************************************
  * @file           : main.c
  * @brief          : Main program body
  ******************************************************************************
  * @attention
  *
  * Copyright (c) 2026 STMicroelectronics.
  * All rights reserved.
  *
  * This software is licensed under terms that can be found in the LICENSE file
  * in the root directory of this software component.
  * If no LICENSE file comes with this software, it is provided AS-IS.
  *
  ******************************************************************************
  */
/* USER CODE END Header */
/* Includes ------------------------------------------------------------------*/
#include "main.h"

/* Private includes ----------------------------------------------------------*/
/* USER CODE BEGIN Includes */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "cmox_crypto.h"
#include "public_key.h"
/* USER CODE END Includes */

/* Private typedef -----------------------------------------------------------*/
/* USER CODE BEGIN PTD */

/* USER CODE END PTD */

/* Private define ------------------------------------------------------------*/
/* USER CODE BEGIN PD */

/* USER CODE END PD */

/* Private macro -------------------------------------------------------------*/
/* USER CODE BEGIN PM */

/* USER CODE END PM */

/* Private variables ---------------------------------------------------------*/
UART_HandleTypeDef huart2;

/* USER CODE BEGIN PV */

/* USER CODE END PV */

/* Private function prototypes -----------------------------------------------*/
void SystemClock_Config(void);
static void MX_GPIO_Init(void);
static void MX_USART2_UART_Init(void);
/* USER CODE BEGIN PFP */

/* USER CODE END PFP */

/* Private user code ---------------------------------------------------------*/
/* USER CODE BEGIN 0 */
int __io_putchar(int ch)
{
  HAL_UART_Transmit(&huart2, (uint8_t *)&ch, 1, HAL_MAX_DELAY);
  return ch;
}
#define APP_ADDRESS   0x0800C000U
#define RAM_START     0x20000000U
#define RAM_END       0x20009000U   /* 36 KB of RAM */

static void jump_to_application(void)
{
  uint32_t app_stack = *(volatile uint32_t *)APP_ADDRESS;
  uint32_t app_reset = *(volatile uint32_t *)(APP_ADDRESS + 4U);

  /* Is there a real application? Its stack pointer must point into RAM */
  if (app_stack < RAM_START || app_stack > RAM_END)
  {
    printf("No valid application found\r\n");
    return;
  }

  printf("Jumping to application...\r\n");

  /* Leave the chip clean for the application */
  __disable_irq();
  SysTick->CTRL = 0;
  SysTick->LOAD = 0;
  SysTick->VAL  = 0;
  NVIC->ICER[0] = 0xFFFFFFFFU;   /* disable all interrupts */
  NVIC->ICPR[0] = 0xFFFFFFFFU;   /* clear pending interrupts */
  HAL_UART_DeInit(&huart2);
  HAL_RCC_DeInit();
  HAL_DeInit();

  /* Load the application's stack pointer, then run its Reset_Handler */
  __set_MSP(app_stack);
  ((void (*)(void))app_reset)();
}
/* ---------- Bootloader configuration shell ---------- */
#define CFG_FLASH_START    0x08000000U
#define CFG_FLASH_END      0x08020000U
#define CFG_PAGE_SIZE      2048U
#define CFG_APP_FIRST_PAGE 24U   /* pages 0..23 = bootloader (protected) */

static char    cfg_line[200];
static uint8_t cfg_data[64];

static void read_line(char *buf, uint32_t max)
{
  uint32_t n = 0;
  uint8_t c;

  for (;;)
  {
    __HAL_UART_CLEAR_OREFLAG(&huart2);
    if (HAL_UART_Receive(&huart2, &c, 1, 100) != HAL_OK) { continue; }

    if (c == '\r' || c == '\n')
    {
      if (n > 0U) { buf[n] = '\0'; printf("\r\n"); return; }
    }
    else if (c == 0x08 || c == 0x7F)
    {
      if (n > 0U) { n--; printf("\b \b"); }
    }
    else if (c >= 32U && n < (max - 1U))
    {
      buf[n++] = (char)c;
      printf("%c", c);
    }
  }
}

static int hex_to_bytes(const char *hex, uint8_t *out, size_t max_out)
{
  size_t n = strlen(hex);
  if (n == 0U || (n % 2U) != 0U || (n / 2U) > max_out) { return -1; }

  for (size_t i = 0; i < n / 2U; i++)
  {
    uint8_t v = 0;
    for (size_t k = 0; k < 2U; k++)
    {
      char c = hex[2U * i + k];
      uint8_t d;
      if      (c >= '0' && c <= '9') { d = (uint8_t)(c - '0'); }
      else if (c >= 'a' && c <= 'f') { d = (uint8_t)(c - 'a' + 10); }
      else if (c >= 'A' && c <= 'F') { d = (uint8_t)(c - 'A' + 10); }
      else { return -1; }
      v = (uint8_t)((v << 4) | d);
    }
    out[i] = v;
  }
  return (int)(n / 2U);
}

static void cfg_read(const char *a_addr, const char *a_len)
{
  if (a_addr == NULL || a_len == NULL) { printf("usage: read <addr> <len>\r\n"); return; }

  uint32_t addr = strtoul(a_addr, NULL, 0);
  uint32_t len  = strtoul(a_len, NULL, 0);

  if (len == 0U || len > 256U || addr < CFG_FLASH_START ||
      addr >= CFG_FLASH_END || len > (CFG_FLASH_END - addr))
  {
    printf("Bad range (flash is 0x08000000 - 0x0801FFFF, max 256 bytes)\r\n");
    return;
  }

  for (uint32_t i = 0; i < len; i++)
  {
    if ((i % 16U) == 0U) { printf("\r\n%08lx: ", (unsigned long)(addr + i)); }
    printf("%02x ", *(const volatile uint8_t *)(addr + i));
  }
  printf("\r\n");
}

static void cfg_erase(const char *a_page)
{
  if (a_page == NULL) { printf("usage: erase <page 24..63>\r\n"); return; }

  uint32_t page = strtoul(a_page, NULL, 0);
  if (page < CFG_APP_FIRST_PAGE || page >= ((CFG_FLASH_END - CFG_FLASH_START) / CFG_PAGE_SIZE))
  {
    printf("Refused: pages 0..23 are the bootloader. Use 24..63\r\n");
    return;
  }

  FLASH_EraseInitTypeDef er = {0};
  uint32_t page_error = 0;
  er.TypeErase = FLASH_TYPEERASE_PAGES;
  er.Banks     = FLASH_BANK_1;
  er.Page      = page;
  er.NbPages   = 1;

  HAL_FLASH_Unlock();
  HAL_StatusTypeDef st = HAL_FLASHEx_Erase(&er, &page_error);
  HAL_FLASH_Lock();

  if (st == HAL_OK) { printf("Page %lu erased\r\n", (unsigned long)page); }
  else              { printf("Erase failed\r\n"); }
}

static void cfg_write(const char *a_addr, const char *a_hex)
{
  if (a_addr == NULL || a_hex == NULL) { printf("usage: write <addr> <hex>\r\n"); return; }

  uint32_t addr = strtoul(a_addr, NULL, 0);
  int len = hex_to_bytes(a_hex, cfg_data, sizeof(cfg_data));

  if (len <= 0 || (len % 8) != 0 || (addr % 8U) != 0U)
  {
    printf("Need: address multiple of 8 and data length multiple of 8 bytes (16 hex chars)\r\n");
    return;
  }
  if (addr < (CFG_FLASH_START + CFG_APP_FIRST_PAGE * CFG_PAGE_SIZE) ||
      addr >= CFG_FLASH_END || (uint32_t)len > (CFG_FLASH_END - addr))
  {
    printf("Refused: bootloader area is protected (0x0800C000 and above only)\r\n");
    return;
  }

  uint8_t ok = 1;
  HAL_FLASH_Unlock();
  for (int i = 0; i < len; i += 8)
  {
    uint64_t dw;
    memcpy(&dw, &cfg_data[i], 8);
    if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_DOUBLEWORD, addr + (uint32_t)i, dw) != HAL_OK)
    {
      ok = 0;
      break;
    }
  }
  HAL_FLASH_Lock();

  if (ok && memcmp((const void *)addr, cfg_data, (size_t)len) == 0)
  {
    printf("Written and verified (%d bytes)\r\n", len);
  }
  else
  {
    printf("Write failed (was the page erased first?)\r\n");
  }
}
/* ---------- Security option bytes ---------- */
static void ob_get_wrp(uint32_t area, uint32_t *start, uint32_t *end)
{
  FLASH_OBProgramInitTypeDef ob = {0};
  ob.WRPArea = area;
  HAL_FLASHEx_OBGetConfig(&ob);
  *start = ob.WRPStartOffset;
  *end   = ob.WRPEndOffset;
}

static uint8_t ob_bootloader_is_protected(void)
{
  uint32_t s, e;
  ob_get_wrp(OB_WRPAREA_ZONE_A, &s, &e);
  return (s == 0U && e >= (CFG_APP_FIRST_PAGE - 1U)) ? 1U : 0U;
}

static void ob_print_status(void)
{
  FLASH_OBProgramInitTypeDef ob = {0};
  uint32_t s, e;

  ob.WRPArea = OB_WRPAREA_ZONE_A;
  HAL_FLASHEx_OBGetConfig(&ob);

  if (ob.RDPLevel == OB_RDP_LEVEL_0)      { printf("[OB] RDP : level 0 (no read protection)\r\n"); }
  else if (ob.RDPLevel == OB_RDP_LEVEL_2) { printf("[OB] RDP : level 2 (permanent)\r\n"); }
  else                                    { printf("[OB] RDP : level 1 (debug reads blocked)\r\n"); }

  ob_get_wrp(OB_WRPAREA_ZONE_A, &s, &e);
  if (s <= e) { printf("[OB] WRP : pages %lu-%lu write-protected\r\n", (unsigned long)s, (unsigned long)e); }
  else        { printf("[OB] WRP : off\r\n"); }

  if (ob_bootloader_is_protected()) { printf("[OB] Bootloader is write-protected: OK\r\n"); }
  else                              { printf("[OB] WARNING: bootloader NOT write-protected (hold B1, then: ob wrp on)\r\n"); }
}

static void ob_set_wrp(uint8_t enable)
{
  FLASH_OBProgramInitTypeDef ob = {0};

  ob.OptionType     = OPTIONBYTE_WRP;
  ob.WRPArea        = OB_WRPAREA_ZONE_A;
  /* start > end means "no protection" */
  ob.WRPStartOffset = enable ? 0U : 63U;
  ob.WRPEndOffset   = enable ? (CFG_APP_FIRST_PAGE - 1U) : 0U;

  HAL_FLASH_Unlock();
  HAL_FLASH_OB_Unlock();
  HAL_StatusTypeDef st = HAL_FLASHEx_OBProgram(&ob);

  if (st == HAL_OK)
  {
    printf("Option bytes written. The board resets now...\r\n");
    HAL_FLASH_OB_Launch();        /* applies the option bytes and resets the chip */
  }
  else
  {
    printf("Option byte programming failed\r\n");
  }
  HAL_FLASH_OB_Lock();
  HAL_FLASH_Lock();
}

static void cfg_ob(const char *a1, const char *a2)
{
  if (a1 == NULL)
  {
    ob_print_status();
  }
  else if (strcmp(a1, "wrp") == 0 && a2 != NULL && strcmp(a2, "on") == 0)
  {
    ob_set_wrp(1U);
  }
  else if (strcmp(a1, "wrp") == 0 && a2 != NULL && strcmp(a2, "off") == 0)
  {
    ob_set_wrp(0U);
  }
  else
  {
    printf("usage: ob | ob wrp on | ob wrp off\r\n");
  }
}

/* ---------- Firmware update + application authentication ---------- */
#define FW_CHUNK       64U
#define FW_APP_ADDR    0x0800C000U
#define SIG_PAGE       62U                                        /* signature block page */
#define SIG_ADDR       (CFG_FLASH_START + SIG_PAGE * CFG_PAGE_SIZE) /* 0x0801F000 */
#define SIG_BLOCK_LEN  72U
#define APP_MAX_SIZE   ((SIG_PAGE - CFG_APP_FIRST_PAGE) * CFG_PAGE_SIZE) /* pages 16..61 */

typedef struct
{
  uint32_t size;          /* application size in bytes */
  uint32_t reserved;
  uint8_t  signature[64]; /* ECDSA P-256, r || s */
} sig_block_t;

static uint8_t  fw_buf[FW_CHUNK];
static uint8_t  sig_raw[SIG_BLOCK_LEN];
static uint8_t  ecc_work[2000];
static cmox_ecc_handle_t ecc_ctx;

/* Same CRC32 as Python's zlib.crc32 */
static uint32_t crc32_update(uint32_t crc, const uint8_t *d, uint32_t n)
{
  crc = ~crc;
  while (n--)
  {
    crc ^= *d++;
    for (int k = 0; k < 8; k++)
    {
      crc = (crc >> 1) ^ (0xEDB88320U & (0U - (crc & 1U)));
    }
  }
  return ~crc;
}

static int fw_erase_pages(uint32_t first_page, uint32_t nb)
{
  FLASH_EraseInitTypeDef er = {0};
  uint32_t err = 0;

  er.TypeErase = FLASH_TYPEERASE_PAGES;
  er.Banks     = FLASH_BANK_1;
  er.Page      = first_page;
  er.NbPages   = nb;

  HAL_FLASH_Unlock();
  HAL_StatusTypeDef st = HAL_FLASHEx_Erase(&er, &err);
  HAL_FLASH_Lock();
  return (st == HAL_OK) ? 0 : -1;
}

static int fw_program(uint32_t addr, const uint8_t *data, uint32_t len)
{
  int rc = 0;

  HAL_FLASH_Unlock();
  for (uint32_t i = 0; i < len; i += 8U)
  {
    uint64_t dw;
    memcpy(&dw, &data[i], 8);
    if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_DOUBLEWORD, addr + i, dw) != HAL_OK)
    {
      rc = -1;
      break;
    }
  }
  HAL_FLASH_Lock();
  return rc;
}

/* Returns 1 if the application carries a valid signature, 0 otherwise */
static uint8_t verify_application(void)
{
  const sig_block_t *sb = (const sig_block_t *)SIG_ADDR;
  uint8_t digest[CMOX_SHA256_SIZE];
  size_t digest_len = 0;
  uint32_t fault_check = CMOX_ECC_AUTH_FAIL;

  uint32_t size = sb->size;
  if (size == 0U || size > APP_MAX_SIZE)
  {
    printf("[SIG] no signature found\r\n");
    return 0;
  }

  /* 1. fingerprint (SHA-256) of the application in flash */
  if (cmox_hash_compute(CMOX_SHA256_ALGO,
                        (const uint8_t *)FW_APP_ADDR, size,
                        digest, CMOX_SHA256_SIZE, &digest_len) != CMOX_HASH_SUCCESS)
  {
    printf("[SIG] hash error\r\n");
    return 0;
  }

  /* 2. check the signature with the public key stored in the bootloader */
  cmox_ecc_construct(&ecc_ctx, CMOX_MATH_FUNCS_SUPERFAST256, ecc_work, sizeof(ecc_work));
  cmox_ecc_retval_t rv = cmox_ecdsa_verify(&ecc_ctx, CMOX_ECC_SECP256R1_HIGHMEM,
                                           app_public_key, sizeof(app_public_key),
                                           digest, CMOX_SHA256_SIZE,
                                           sb->signature, sizeof(sb->signature),
                                           &fault_check);
  cmox_ecc_cleanup(&ecc_ctx);

  if (rv == CMOX_ECC_AUTH_SUCCESS && fault_check == CMOX_ECC_AUTH_SUCCESS)
  {
    printf("[SIG] application signature: OK (%lu bytes)\r\n", (unsigned long)size);
    return 1;
  }

  printf("[SIG] application signature: INVALID\r\n");
  return 0;
}

static void cfg_fwupdate(const char *a_size)
{
  if (a_size == NULL) { printf("usage: fwupdate <size in bytes>\r\n"); return; }

  uint32_t size = strtoul(a_size, NULL, 0);
  if (size < FW_CHUNK || size > APP_MAX_SIZE)
  {
    printf("Bad size (64 .. %lu bytes)\r\n", (unsigned long)APP_MAX_SIZE);
    return;
  }

  /* Erase the signature first: a half-written image can never be accepted */
  uint32_t pages = (size + CFG_PAGE_SIZE - 1U) / CFG_PAGE_SIZE;
  if (fw_erase_pages(SIG_PAGE, 1U) != 0 ||
      fw_erase_pages(CFG_APP_FIRST_PAGE, pages) != 0)
  {
    printf("Erase failed\r\n");
    return;
  }

  printf("READY\r\n");

  uint32_t chunks = (size + FW_CHUNK - 1U) / FW_CHUNK;
  for (uint32_t c = 0; c < chunks; c++)
  {
    __HAL_UART_CLEAR_OREFLAG(&huart2);
    if (HAL_UART_Receive(&huart2, fw_buf, FW_CHUNK, 3000) != HAL_OK)
    {
      printf("TIMEOUT\r\n");
      return;
    }
    if (fw_program(FW_APP_ADDR + c * FW_CHUNK, fw_buf, FW_CHUNK) != 0)
    {
      printf("FLASH ERROR\r\n");
      return;
    }
    uint8_t ack = 'K';
    HAL_UART_Transmit(&huart2, &ack, 1, 100);
  }

  uint8_t crc_raw[4];
  if (HAL_UART_Receive(&huart2, crc_raw, 4, 3000) != HAL_OK)
  {
    printf("TIMEOUT (crc)\r\n");
    return;
  }
  uint32_t expected = (uint32_t)crc_raw[0] | ((uint32_t)crc_raw[1] << 8) |
                      ((uint32_t)crc_raw[2] << 16) | ((uint32_t)crc_raw[3] << 24);
  uint32_t computed = crc32_update(0U, (const uint8_t *)FW_APP_ADDR, size);

  if (computed != expected)
  {
    fw_erase_pages(CFG_APP_FIRST_PAGE, 1U);   /* a broken image must not boot */
    printf("CRC ERROR: application erased\r\n");
    return;
  }

  /* CRC is fine: ask the PC for the signature block (72 bytes) */
  uint8_t req = 'S';
  HAL_UART_Transmit(&huart2, &req, 1, 100);
  __HAL_UART_CLEAR_OREFLAG(&huart2);
  if (HAL_UART_Receive(&huart2, sig_raw, SIG_BLOCK_LEN, 3000) != HAL_OK)
  {
    printf("TIMEOUT (signature)\r\n");
    return;
  }
  if (fw_program(SIG_ADDR, sig_raw, SIG_BLOCK_LEN) != 0)
  {
    printf("FLASH ERROR (signature)\r\n");
    return;
  }

  if (verify_application())
  {
    printf("UPDATE OK (%lu bytes, crc %08lx)\r\n", (unsigned long)size, (unsigned long)computed);
  }
  else
  {
    printf("UPDATE REJECTED: signature invalid\r\n");
  }
}

static void config_shell(void)
{
  printf("\r\n*** Bootloader configuration shell (type help) ***\r\n> ");

  for (;;)
  {
    read_line(cfg_line, sizeof(cfg_line));

    char *cmd = strtok(cfg_line, " ");
    char *a1  = strtok(NULL, " ");
    char *a2  = strtok(NULL, " ");

    if (cmd == NULL) { printf("> "); continue; }

    if (strcmp(cmd, "help") == 0)
    {
      printf("Commands:\r\n");
      printf("  read <addr> <len>   dump flash (max 256 bytes)\r\n");
      printf("  erase <page>        erase one 2 KB page (24..63)\r\n");
      printf("  write <addr> <hex>  program flash (8-byte aligned, max 64 bytes)\r\n");
      printf("  ob [wrp on|off]     show option bytes / lock or unlock the bootloader\r\n");
      printf("  fwupdate <size>     receive a new application (use tools/fw_update.py)\r\n");
      printf("  boot                leave the shell and start the application\r\n");
    }
    else if (strcmp(cmd, "read") == 0)     { cfg_read(a1, a2); }
    else if (strcmp(cmd, "erase") == 0)    { cfg_erase(a1); }
    else if (strcmp(cmd, "write") == 0)    { cfg_write(a1, a2); }
    else if (strcmp(cmd, "ob") == 0)       { cfg_ob(a1, a2); }
    else if (strcmp(cmd, "fwupdate") == 0) { cfg_fwupdate(a1); }
    else if (strcmp(cmd, "boot") == 0)     { return; }
    else { printf("Unknown command (type help)\r\n"); }

    printf("> ");
  }
}
/* USER CODE END 0 */

/**
  * @brief  The application entry point.
  * @retval int
  */
int main(void)
{

  /* USER CODE BEGIN 1 */

  /* USER CODE END 1 */

  /* MCU Configuration--------------------------------------------------------*/

  /* Reset of all peripherals, Initializes the Flash interface and the Systick. */
  HAL_Init();

  /* USER CODE BEGIN Init */

  /* USER CODE END Init */

  /* Configure the system clock */
  SystemClock_Config();

  /* USER CODE BEGIN SysInit */

  /* USER CODE END SysInit */

  /* Initialize all configured peripherals */
  MX_GPIO_Init();
  MX_USART2_UART_Init();
  /* USER CODE BEGIN 2 */
  setvbuf(stdout, NULL, _IONBF, 0);
  printf("\r\nBootloader v1.0\r\n");
  ob_print_status();

  /* Button B1 is on PC13 (pressed = low): set it up as an input with pull-up */
  __HAL_RCC_GPIOC_CLK_ENABLE();
  GPIO_InitTypeDef btn = {0};
  btn.Pin  = GPIO_PIN_13;
  btn.Mode = GPIO_MODE_INPUT;
  btn.Pull = GPIO_PULLUP;
  HAL_GPIO_Init(GPIOC, &btn);
  HAL_Delay(10);

  uint8_t force_shell = (HAL_GPIO_ReadPin(GPIOC, GPIO_PIN_13) == GPIO_PIN_RESET) ? 1U : 0U;

  for (;;)
  {
    if (force_shell)
    {
      config_shell();               /* returns when you type "boot" */
      force_shell = 0U;
    }

    if (verify_application())
    {
      jump_to_application();        /* only returns if the jump was refused */
    }

    printf("Application not started: staying in the configuration shell\r\n");
    force_shell = 1U;
  }
  /* USER CODE END 2 */

  /* Infinite loop */
  /* USER CODE BEGIN WHILE */
  while (1)
  {
    /* USER CODE END WHILE */

    /* USER CODE BEGIN 3 */
	  HAL_GPIO_TogglePin(LED_GREEN_GPIO_Port, LED_GREEN_Pin);
	  HAL_Delay(500);
  }
  /* USER CODE END 3 */
}

/**
  * @brief System Clock Configuration
  * @retval None
  */
void SystemClock_Config(void)
{
  RCC_OscInitTypeDef RCC_OscInitStruct = {0};
  RCC_ClkInitTypeDef RCC_ClkInitStruct = {0};

  /** Configure the main internal regulator output voltage
  */
  HAL_PWREx_ControlVoltageScaling(PWR_REGULATOR_VOLTAGE_SCALE1);

  /** Initializes the RCC Oscillators according to the specified parameters
  * in the RCC_OscInitTypeDef structure.
  */
  RCC_OscInitStruct.OscillatorType = RCC_OSCILLATORTYPE_HSI;
  RCC_OscInitStruct.HSIState = RCC_HSI_ON;
  RCC_OscInitStruct.HSIDiv = RCC_HSI_DIV1;
  RCC_OscInitStruct.HSICalibrationValue = RCC_HSICALIBRATION_DEFAULT;
  RCC_OscInitStruct.PLL.PLLState = RCC_PLL_ON;
  RCC_OscInitStruct.PLL.PLLSource = RCC_PLLSOURCE_HSI;
  RCC_OscInitStruct.PLL.PLLM = RCC_PLLM_DIV1;
  RCC_OscInitStruct.PLL.PLLN = 8;
  RCC_OscInitStruct.PLL.PLLP = RCC_PLLP_DIV2;
  RCC_OscInitStruct.PLL.PLLR = RCC_PLLR_DIV2;
  if (HAL_RCC_OscConfig(&RCC_OscInitStruct) != HAL_OK)
  {
    Error_Handler();
  }

  /** Initializes the CPU, AHB and APB buses clocks
  */
  RCC_ClkInitStruct.ClockType = RCC_CLOCKTYPE_HCLK|RCC_CLOCKTYPE_SYSCLK
                              |RCC_CLOCKTYPE_PCLK1;
  RCC_ClkInitStruct.SYSCLKSource = RCC_SYSCLKSOURCE_PLLCLK;
  RCC_ClkInitStruct.AHBCLKDivider = RCC_SYSCLK_DIV1;
  RCC_ClkInitStruct.APB1CLKDivider = RCC_HCLK_DIV1;

  if (HAL_RCC_ClockConfig(&RCC_ClkInitStruct, FLASH_LATENCY_2) != HAL_OK)
  {
    Error_Handler();
  }
}

/**
  * @brief USART2 Initialization Function
  * @param None
  * @retval None
  */
static void MX_USART2_UART_Init(void)
{

  /* USER CODE BEGIN USART2_Init 0 */

  /* USER CODE END USART2_Init 0 */

  /* USER CODE BEGIN USART2_Init 1 */

  /* USER CODE END USART2_Init 1 */
  huart2.Instance = USART2;
  huart2.Init.BaudRate = 115200;
  huart2.Init.WordLength = UART_WORDLENGTH_8B;
  huart2.Init.StopBits = UART_STOPBITS_1;
  huart2.Init.Parity = UART_PARITY_NONE;
  huart2.Init.Mode = UART_MODE_TX_RX;
  huart2.Init.HwFlowCtl = UART_HWCONTROL_NONE;
  huart2.Init.OverSampling = UART_OVERSAMPLING_16;
  huart2.Init.OneBitSampling = UART_ONE_BIT_SAMPLE_DISABLE;
  huart2.Init.ClockPrescaler = UART_PRESCALER_DIV1;
  huart2.AdvancedInit.AdvFeatureInit = UART_ADVFEATURE_NO_INIT;
  if (HAL_UART_Init(&huart2) != HAL_OK)
  {
    Error_Handler();
  }
  if (HAL_UARTEx_SetTxFifoThreshold(&huart2, UART_TXFIFO_THRESHOLD_1_8) != HAL_OK)
  {
    Error_Handler();
  }
  if (HAL_UARTEx_SetRxFifoThreshold(&huart2, UART_RXFIFO_THRESHOLD_1_8) != HAL_OK)
  {
    Error_Handler();
  }
  if (HAL_UARTEx_DisableFifoMode(&huart2) != HAL_OK)
  {
    Error_Handler();
  }
  /* USER CODE BEGIN USART2_Init 2 */

  /* USER CODE END USART2_Init 2 */

}

/**
  * @brief GPIO Initialization Function
  * @param None
  * @retval None
  */
static void MX_GPIO_Init(void)
{
  GPIO_InitTypeDef GPIO_InitStruct = {0};
  /* USER CODE BEGIN MX_GPIO_Init_1 */

  /* USER CODE END MX_GPIO_Init_1 */

  /* GPIO Ports Clock Enable */
  __HAL_RCC_GPIOC_CLK_ENABLE();
  __HAL_RCC_GPIOF_CLK_ENABLE();
  __HAL_RCC_GPIOA_CLK_ENABLE();

  /*Configure GPIO pin Output Level */
  HAL_GPIO_WritePin(LED_GREEN_GPIO_Port, LED_GREEN_Pin, GPIO_PIN_RESET);

  /*Configure GPIO pin : LED_GREEN_Pin */
  GPIO_InitStruct.Pin = LED_GREEN_Pin;
  GPIO_InitStruct.Mode = GPIO_MODE_OUTPUT_PP;
  GPIO_InitStruct.Pull = GPIO_NOPULL;
  GPIO_InitStruct.Speed = GPIO_SPEED_FREQ_HIGH;
  HAL_GPIO_Init(LED_GREEN_GPIO_Port, &GPIO_InitStruct);

  /* USER CODE BEGIN MX_GPIO_Init_2 */

  /* USER CODE END MX_GPIO_Init_2 */
}

/* USER CODE BEGIN 4 */

/* USER CODE END 4 */

/**
  * @brief  This function is executed in case of error occurrence.
  * @retval None
  */
void Error_Handler(void)
{
  /* USER CODE BEGIN Error_Handler_Debug */
  /* User can add his own implementation to report the HAL error return state */
  __disable_irq();
  while (1)
  {
  }
  /* USER CODE END Error_Handler_Debug */
}
#ifdef USE_FULL_ASSERT
/**
  * @brief  Reports the name of the source file and the source line number
  *         where the assert_param error has occurred.
  * @param  file: pointer to the source file name
  * @param  line: assert_param error line source number
  * @retval None
  */
void assert_failed(uint8_t *file, uint32_t line)
{
  /* USER CODE BEGIN 6 */
  /* User can add his own implementation to report the file name and line number,
     ex: printf("Wrong parameters value: file %s on line %d\r\n", file, line) */
  /* USER CODE END 6 */
}
#endif /* USE_FULL_ASSERT */
