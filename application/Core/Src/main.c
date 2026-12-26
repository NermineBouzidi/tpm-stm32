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
#include "cmox_crypto.h"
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

/* ---------- UART receive: ring buffer filled by interrupt ---------- */
#define RING_SIZE 256U
static uint8_t rx_byte;
static volatile uint8_t ring[RING_SIZE];
static volatile uint8_t ring_head = 0;
static uint8_t ring_tail = 0;

void HAL_UART_RxCpltCallback(UART_HandleTypeDef *huart)
{
  if (huart->Instance == USART2)
  {
    ring[ring_head] = rx_byte;
    ring_head = (ring_head + 1U) % RING_SIZE;
    HAL_UART_Receive_IT(&huart2, &rx_byte, 1);   /* wait for next byte */
  }
}

/* ---------- AES-GCM service ---------- */
#define AES_KEY_SIZE    16U
#define GCM_NONCE_SIZE  12U
#define GCM_TAG_SIZE    16U
#define AES_MAX_PLAIN   32U

/* The AES key lives alone in the last flash page (0x0801F800) */
__attribute__((section(".aes_key"), used))
const uint8_t aes_key[AES_KEY_SIZE] =
{
  0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
  0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
};

/* Additional authenticated data: checked, but not encrypted */
static const uint8_t aad[] = "TPM";

static uint32_t nonce_counter = 0;

/* No hardware RNG on the G070: nonce = uptime + counter + chip unique ID */
static void make_nonce(uint8_t nonce[GCM_NONCE_SIZE])
{
  uint32_t tick = HAL_GetTick();
  uint32_t uid  = HAL_GetUIDw0() ^ HAL_GetUIDw1() ^ HAL_GetUIDw2();
  nonce_counter++;
  memcpy(&nonce[0], &tick, 4);
  memcpy(&nonce[4], &nonce_counter, 4);
  memcpy(&nonce[8], &uid, 4);
}

static void print_hex(const uint8_t *d, size_t n)
{
  for (size_t i = 0; i < n; i++) { printf("%02x", d[i]); }
}

/* Returns the number of bytes, or -1 if the text is not valid hex */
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

static void cmd_aesenc(const char *text)
{
  size_t len = strlen(text);
  uint8_t nonce[GCM_NONCE_SIZE];
  uint8_t out[AES_MAX_PLAIN + GCM_TAG_SIZE];
  size_t out_len = 0;

  if (len == 0U || len > AES_MAX_PLAIN)
  {
    printf("Text must be 1 to %u characters\r\n", (unsigned)AES_MAX_PLAIN);
    return;
  }

  make_nonce(nonce);

  cmox_cipher_retval_t rv = cmox_aead_encrypt(CMOX_AESFAST_GCMFAST_ENC_ALGO,
                              (const uint8_t *)text, len,
                              GCM_TAG_SIZE,
                              aes_key, AES_KEY_SIZE,
                              nonce, GCM_NONCE_SIZE,
                              aad, sizeof(aad) - 1U,
                              out, &out_len);
  if (rv != CMOX_CIPHER_SUCCESS)
  {
    printf("AES error\r\n");
    return;
  }

  /* Output format: nonce | ciphertext | tag */
  print_hex(nonce, GCM_NONCE_SIZE);
  print_hex(out, out_len);
  printf("\r\n");
}

static void cmd_aesdec(const char *hex)
{
  uint8_t blob[GCM_NONCE_SIZE + AES_MAX_PLAIN + GCM_TAG_SIZE];
  uint8_t plain[AES_MAX_PLAIN + 1U];
  size_t plain_len = 0;

  int blob_len = hex_to_bytes(hex, blob, sizeof(blob));
  if (blob_len < (int)(GCM_NONCE_SIZE + 1U + GCM_TAG_SIZE))
  {
    printf("Invalid hex input\r\n");
    return;
  }

  cmox_cipher_retval_t rv = cmox_aead_decrypt(CMOX_AESFAST_GCMFAST_DEC_ALGO,
                              &blob[GCM_NONCE_SIZE],
                              (size_t)blob_len - GCM_NONCE_SIZE,
                              GCM_TAG_SIZE,
                              aes_key, AES_KEY_SIZE,
                              blob, GCM_NONCE_SIZE,
                              aad, sizeof(aad) - 1U,
                              plain, &plain_len);

  if (rv == CMOX_CIPHER_AUTH_SUCCESS)
  {
    plain[plain_len] = '\0';
    printf("%s\r\n", plain);
  }
  else if (rv == CMOX_CIPHER_AUTH_FAIL)
  {
    printf("Authentication failed: data was modified or wrong key\r\n");
  }
  else
  {
    printf("AES error\r\n");
  }
}

/* ---------- Shell ---------- */
#define APP_VERSION "1.1"
static char line[160];
static uint8_t line_len = 0;

static void shell_execute(char *cmd)
{
  if (strcmp(cmd, "help") == 0)
  {
    printf("Commands:\r\n");
    printf("  help           show this list\r\n");
    printf("  version        show application version\r\n");
    printf("  uptime         time since boot in ms\r\n");
    printf("  sha256 <text>  SHA-256 hash of the text\r\n");
    printf("  sha224 <text>  SHA-224 hash of the text\r\n");
    printf("  aesenc <text>  AES-GCM encrypt (max 32 chars)\r\n");
    printf("  aesdec <hex>   AES-GCM decrypt\r\n");
  }
  else if (strcmp(cmd, "version") == 0)
  {
    printf("Application v%s\r\n", APP_VERSION);
  }
  else if (strcmp(cmd, "uptime") == 0)
  {
    printf("%lu ms\r\n", (unsigned long)HAL_GetTick());
  }
  else if (strncmp(cmd, "sha256 ", 7) == 0)
  {
    const char *msg = cmd + 7;
    uint8_t digest[CMOX_SHA256_SIZE];
    size_t digest_len = 0;

    cmox_hash_retval_t rv = cmox_hash_compute(CMOX_SHA256_ALGO,
                                              (const uint8_t *)msg, strlen(msg),
                                              digest, CMOX_SHA256_SIZE,
                                              &digest_len);
    if (rv != CMOX_HASH_SUCCESS)
    {
      printf("SHA-256 error\r\n");
    }
    else
    {
      for (size_t i = 0; i < digest_len; i++)
      {
        printf("%02x", digest[i]);
      }
      printf("\r\n");
    }
  }
  else if (strncmp(cmd, "sha224 ", 7) == 0)
  {
    const char *msg = cmd + 7;
    uint8_t digest[CMOX_SHA224_SIZE];
    size_t digest_len = 0;

    cmox_hash_retval_t rv = cmox_hash_compute(CMOX_SHA224_ALGO,
                                              (const uint8_t *)msg, strlen(msg),
                                              digest, CMOX_SHA224_SIZE,
                                              &digest_len);
    if (rv != CMOX_HASH_SUCCESS)
    {
      printf("SHA-224 error\r\n");
    }
    else
    {
      for (size_t i = 0; i < digest_len; i++)
      {
        printf("%02x", digest[i]);
      }
      printf("\r\n");
    }
  }
  else if (strncmp(cmd, "aesenc ", 7) == 0)
  {
    cmd_aesenc(cmd + 7);
  }
  else if (strncmp(cmd, "aesdec ", 7) == 0)
  {
    cmd_aesdec(cmd + 7);
  }
  else
  {
    printf("Unknown command: %s (type help)\r\n", cmd);
  }
}

static void shell_poll(void)
{
  while (ring_tail != ring_head)
  {
    char c = (char)ring[ring_tail];
    ring_tail = (ring_tail + 1U) % RING_SIZE;

    if (c == '\r' || c == '\n')
    {
      if (line_len > 0)
      {
        line[line_len] = '\0';
        printf("\r\n");
        shell_execute(line);
        line_len = 0;
        printf("> ");
      }
      else if (c == '\r')
      {
        printf("\r\n> ");
      }
    }
    else if (c == 0x08 || c == 0x7F)            /* backspace */
    {
      if (line_len > 0) { line_len--; printf("\b \b"); }
    }
    else if (c >= 32 && line_len < sizeof(line) - 1U)
    {
      line[line_len++] = c;
      printf("%c", c);                          /* echo what you type */
    }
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
	SCB->VTOR = 0x08008000;
	__enable_irq();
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
  printf("\r\nApplication v1.0 started\r\n");
  HAL_UART_Receive_IT(&huart2, &rx_byte, 1);
  printf("Type help\r\n> ");
  /* USER CODE END 2 */

  /* Infinite loop */
  /* USER CODE BEGIN WHILE */
  while (1)
  {
    /* USER CODE END WHILE */

    /* USER CODE BEGIN 3 */
	  static uint32_t last_blink = 0;
	  if (HAL_GetTick() - last_blink >= 100U)
	  {
	    last_blink = HAL_GetTick();
	    HAL_GPIO_TogglePin(LED_GREEN_GPIO_Port, LED_GREEN_Pin);
	  }
	  shell_poll();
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
