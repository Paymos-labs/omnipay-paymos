<?php

declare(strict_types=1);

/**
 * Standalone environment-isolation verification runner for omnipay-paymos.
 *
 * Runs without Composer / vendor by providing minimal Omnipay v3 + PSR-7
 * interface stubs when vendor/autoload.php is absent, executes `php -l`
 * across all PHP files in src/ and tests/, and runs real production classes
 * (AcceptNotificationRequest, AcceptNotificationResponse, FetchTransactionRequest,
 * FetchTransactionResponse) against fail-closed cross-environment cases.
 */

namespace Money {
    if (!interface_exists(Currencies::class)) {
        interface Currencies
        {
        }
    }
}

namespace Symfony\Component\HttpFoundation {
    if (!class_exists(Request::class)) {
        class Request
        {
        }
    }
}

namespace Omnipay\Common {
    if (!interface_exists(ItemInterface::class)) {
        interface ItemInterface
        {
            public function getName();

            public function getDescription();

            public function getQuantity();

            public function getPrice();
        }
    }

    if (!class_exists(AbstractGateway::class)) {
        abstract class AbstractGateway
        {
            /** @var array<string, mixed> */
            protected $parameters = [];

            /** @var mixed */
            protected $httpClient;

            /** @var mixed */
            protected $httpRequest;

            public function __construct($httpClient = null, $httpRequest = null)
            {
                $this->httpClient = $httpClient;
                $this->httpRequest = $httpRequest;
            }

            /**
             * @return array<string, mixed>
             */
            public function getDefaultParameters()
            {
                return [];
            }

            /**
             * @param array<string, mixed> $parameters
             * @return $this
             */
            public function initialize(array $parameters = [])
            {
                $this->parameters = $this->getDefaultParameters();
                foreach ($parameters as $key => $value) {
                    $setter = 'set' . ucfirst((string) $key);
                    if (method_exists($this, $setter)) {
                        $this->{$setter}($value);
                    } else {
                        $this->parameters[$key] = $value;
                    }
                }

                return $this;
            }

            /**
             * @return array<string, mixed>
             */
            public function getParameters()
            {
                return $this->parameters;
            }

            public function getParameter($key)
            {
                return $this->parameters[$key] ?? null;
            }

            public function setParameter($key, $value)
            {
                $this->parameters[$key] = $value;

                return $this;
            }

            public function getTestMode()
            {
                return $this->getParameter('testMode');
            }

            public function setTestMode($value)
            {
                return $this->setParameter('testMode', $value);
            }

            protected function getDefaultHttpClient()
            {
                return null;
            }
        }
    }
}

namespace Psr\Http\Message {
    if (!interface_exists(StreamInterface::class)) {
        interface StreamInterface
        {
            public function getSize();

            public function isSeekable();

            public function rewind();

            public function eof();

            public function read($length);
        }
    }

    if (!interface_exists(ResponseInterface::class)) {
        interface ResponseInterface
        {
            public function getStatusCode();

            public function getBody();
        }
    }
}

namespace Omnipay\Common\Exception {
    if (!class_exists(InvalidRequestException::class)) {
        class InvalidRequestException extends \Exception
        {
        }
    }
}

namespace Omnipay\Common\Http {
    if (!interface_exists(ClientInterface::class)) {
        interface ClientInterface
        {
            public function request($method, $uri, array $headers = [], $body = null, $protocolVersion = '1.1');
        }
    }
}

namespace Omnipay\Common\Message {
    if (!interface_exists(RequestInterface::class)) {
        interface RequestInterface
        {
            public function getData();

            public function send();

            public function sendData($data);
        }
    }

    if (!interface_exists(ResponseInterface::class)) {
        interface ResponseInterface
        {
            public function getRequest();

            public function getData();

            public function isSuccessful();
        }
    }

    if (!interface_exists(RedirectResponseInterface::class)) {
        interface RedirectResponseInterface extends ResponseInterface
        {
            public function isRedirect();

            public function getRedirectUrl();

            public function getRedirectMethod();

            public function getRedirectData();
        }
    }

    if (!interface_exists(NotificationInterface::class)) {
        interface NotificationInterface extends ResponseInterface
        {
            public const STATUS_COMPLETED = 'completed';
            public const STATUS_PENDING = 'pending';
            public const STATUS_FAILED = 'failed';

            public function getTransactionReference();

            public function getTransactionStatus();

            public function getMessage();
        }
    }

    if (!class_exists(AbstractRequest::class)) {
        abstract class AbstractRequest implements RequestInterface
        {
            /** @var array<string, mixed> */
            protected $parameters = [];

            /** @var mixed */
            protected $httpClient;

            /** @var mixed */
            protected $httpRequest;

            public function __construct($httpClient = null, $httpRequest = null)
            {
                $this->httpClient = $httpClient;
                $this->httpRequest = $httpRequest;
            }

            /**
             * @param array<string, mixed> $parameters
             * @return $this
             */
            public function initialize(array $parameters = [])
            {
                foreach ($parameters as $key => $value) {
                    $setter = 'set' . ucfirst((string) $key);
                    if (method_exists($this, $setter)) {
                        $this->{$setter}($value);
                    } else {
                        $this->parameters[$key] = $value;
                    }
                }

                return $this;
            }

            /**
             * @return array<string, mixed>
             */
            public function getParameters()
            {
                return $this->parameters;
            }

            public function getParameter($key)
            {
                return $this->parameters[$key] ?? null;
            }

            public function setParameter($key, $value)
            {
                $this->parameters[$key] = $value;

                return $this;
            }

            public function getTestMode()
            {
                return $this->getParameter('testMode');
            }

            public function setTestMode($value)
            {
                return $this->setParameter('testMode', $value);
            }

            public function getCurrency()
            {
                return $this->getParameter('currency');
            }

            public function setCurrency($value)
            {
                return $this->setParameter('currency', $value);
            }

            public function getAmount()
            {
                return $this->getParameter('amount');
            }

            public function setAmount($value)
            {
                return $this->setParameter('amount', $value);
            }

            public function getTransactionId()
            {
                return $this->getParameter('transactionId');
            }

            public function setTransactionId($value)
            {
                return $this->setParameter('transactionId', $value);
            }

            public function getItems()
            {
                return $this->getParameter('items');
            }

            public function getTransactionReference()
            {
                return $this->getParameter('transactionReference');
            }

            public function setTransactionReference($value)
            {
                return $this->setParameter('transactionReference', $value);
            }

            public function send()
            {
                return $this->sendData($this->getData());
            }
        }
    }

    if (!class_exists(AbstractResponse::class)) {
        abstract class AbstractResponse implements ResponseInterface
        {
            protected RequestInterface $request;

            /** @var mixed */
            protected $data;

            public function __construct(RequestInterface $request, $data)
            {
                $this->request = $request;
                $this->data = $data;
            }

            public function getRequest()
            {
                return $this->request;
            }

            public function getData()
            {
                return $this->data;
            }

            public function isSuccessful()
            {
                return false;
            }

            public function getCode()
            {
                return null;
            }

            public function getMessage()
            {
                return null;
            }
        }
    }
}

namespace {
    use Omnipay\Common\Exception\InvalidRequestException;
    use Omnipay\Common\Http\ClientInterface;
    use Omnipay\Common\Message\NotificationInterface;
    use Omnipay\Paymos\Exception\WebhookException;
    use Omnipay\Paymos\Gateway;
    use Omnipay\Paymos\Message\AcceptNotificationRequest;
    use Omnipay\Paymos\Message\AcceptNotificationResponse;
    use Omnipay\Paymos\Message\CancelInvoiceRequest;
    use Omnipay\Paymos\Message\CancelInvoiceResponse;
    use Omnipay\Paymos\Message\FetchTransactionRequest;
    use Omnipay\Paymos\Message\FetchTransactionResponse;
    use Omnipay\Paymos\Message\PurchaseRequest;
    use Omnipay\Paymos\Message\PurchaseResponse;
    use Omnipay\Paymos\Support\Catalog;
    use Omnipay\Paymos\Support\Signer;
    use Omnipay\Paymos\Support\WebhookVerifier;
    use Psr\Http\Message\ResponseInterface;
    use Psr\Http\Message\StreamInterface;

    $pluginRoot = dirname(__DIR__);
    $vendorAutoload = $pluginRoot . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'autoload.php';
    if (is_file($vendorAutoload)) {
        require_once $vendorAutoload;
    }

    spl_autoload_register(static function (string $class) use ($pluginRoot): void {
        $prefix = 'Omnipay\\Paymos\\';
        if (!str_starts_with($class, $prefix)) {
            return;
        }
        $relative = substr($class, strlen($prefix));
        $path = $pluginRoot . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR
            . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';
        if (is_file($path)) {
            require_once $path;
        }
    });

    $passed = 0;
    $failed = 0;

    $assertTrue = static function (bool $condition, string $message): void {
        if (!$condition) {
            throw new \RuntimeException($message);
        }
    };

    $assertSame = static function (mixed $expected, mixed $actual, string $message): void {
        if ($expected !== $actual) {
            throw new \RuntimeException(
                $message . ' (expected ' . var_export($expected, true) . ', got ' . var_export($actual, true) . ')'
            );
        }
    };

    $runTest = static function (string $name, callable $fn) use (&$passed, &$failed): void {
        try {
            $fn();
            $passed++;
            echo "PASS {$name}\n";
        } catch (\Throwable $e) {
            $failed++;
            fwrite(STDERR, "FAIL {$name}: {$e->getMessage()}\n");
            fwrite(STDERR, "     at {$e->getFile()}:{$e->getLine()}\n");
        }
    };

    $buildMockResponse = static function (int $status, array $payload): ResponseInterface {
        $json = json_encode($payload, JSON_THROW_ON_ERROR);
        $stream = new class ($json) implements StreamInterface {
            private string $content;
            private int $pos = 0;

            public function __construct(string $content)
            {
                $this->content = $content;
            }

            public function getSize(): int
            {
                return strlen($this->content);
            }

            public function isSeekable(): bool
            {
                return true;
            }

            public function rewind(): void
            {
                $this->pos = 0;
            }

            public function eof(): bool
            {
                return $this->pos >= strlen($this->content);
            }

            public function read($length): string
            {
                $chunk = substr($this->content, $this->pos, (int) $length);
                $this->pos += strlen($chunk);

                return $chunk;
            }
        };

        return new class ($status, $stream) implements ResponseInterface {
            private int $status;
            private StreamInterface $stream;

            public function __construct(int $status, StreamInterface $stream)
            {
                $this->status = $status;
                $this->stream = $stream;
            }

            public function getStatusCode(): int
            {
                return $this->status;
            }

            public function getBody(): StreamInterface
            {
                return $this->stream;
            }
        };
    };

    $buildMockClient = static function (array $responses): ClientInterface {
        return new class ($responses) implements ClientInterface {
            /** @var list<ResponseInterface> */
            private array $queue;

            /** @param list<ResponseInterface> $responses */
            public function __construct(array $responses)
            {
                $this->queue = $responses;
            }

            public function request($method, $uri, array $headers = [], $body = null, $protocolVersion = '1.1'): ResponseInterface
            {
                if ($this->queue === []) {
                    throw new \RuntimeException('Mock HTTP client queue exhausted.');
                }

                return array_shift($this->queue);
            }
        };
    };

    $secret = 'whsec_omnipay_env_test_secret';
    $now = 1700000000;

    $makeWebhookRequest = static function (
        bool $testMode,
        string $projectId,
        array $eventData,
        string $eventType = 'invoice.paid'
    ) use ($secret, $now): AcceptNotificationRequest {
        $rawBody = json_encode([
            'event_id'    => 'evt_env_' . md5(json_encode($eventData, JSON_THROW_ON_ERROR)),
            'event_type'  => $eventType,
            'version'     => 1,
            'occurred_at' => $now,
            'data'        => $eventData,
        ], JSON_THROW_ON_ERROR);
        $sig = WebhookVerifier::buildSignatureHeader($secret, $now, $rawBody);

        $req = new AcceptNotificationRequest();
        $req->initialize([
            'webhookSecret'  => $secret,
            'projectId'      => $projectId,
            'testMode'       => $testMode,
            'httpMethod'     => 'POST',
            'headers'        => ['X-Webhook-Signature' => $sig],
            'rawBody'        => $rawBody,
            'rawQueryString' => '',
            'queryParams'    => [],
            'nowSeconds'     => $now,
        ]);

        return $req;
    };

    // 1. Lint every PHP file in src/ and tests/
    $runTest('php_lint_src_and_tests', static function () use ($pluginRoot, $assertTrue): void {
        $dirs = [
            $pluginRoot . DIRECTORY_SEPARATOR . 'src',
            $pluginRoot . DIRECTORY_SEPARATOR . 'tests',
        ];
        $checked = 0;
        foreach ($dirs as $dir) {
            $iterator = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir));
            /** @var \SplFileInfo $fileInfo */
            foreach ($iterator as $fileInfo) {
                if (!$fileInfo->isFile() || strtolower($fileInfo->getExtension()) !== 'php') {
                    continue;
                }
                $path = $fileInfo->getPathname();
                $proc = proc_open(
                    [PHP_BINARY, '-l', $path],
                    [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                    $pipes
                );
                $assertTrue(is_resource($proc), "Failed to spawn php -l for {$path}");
                $stdout = stream_get_contents($pipes[1]);
                $stderr = stream_get_contents($pipes[2]);
                fclose($pipes[1]);
                fclose($pipes[2]);
                $rc = proc_close($proc);
                $assertTrue($rc === 0, "php -l failed for {$path}: {$stdout}{$stderr}");
                $checked++;
            }
        }
        $assertTrue($checked >= 20, "Expected at least 20 PHP files linted, checked {$checked}");
    });

    // 2. Live AcceptNotificationRequest happy path & sandbox/missing/project rejection
    $runTest('accept_notification_live_rejects_sandbox_missing_nonbool_and_wrong_project', static function () use ($makeWebhookRequest, $assertSame, $assertTrue): void {
        // Matching live webhook succeeds
        $okResp = $makeWebhookRequest(false, 'prj_live_1', [
            'invoice_id' => 'inv_live_1',
            'project_id' => 'prj_live_1',
            'status'     => 'paid',
            'is_test'    => false,
        ])->send();
        $assertTrue($okResp instanceof AcceptNotificationResponse, 'Expected AcceptNotificationResponse');
        $assertSame(false, $okResp->isTest(), 'Expected isTest() === false');
        $assertSame(NotificationInterface::STATUS_COMPLETED, $okResp->getTransactionStatus(), 'Expected STATUS_COMPLETED');
        $assertSame(true, $okResp->isSuccessful(), 'Expected isSuccessful() === true');

        // Sandbox webhook (is_test: true) in live gateway -> 403 environment_mismatch
        $caughtEnv = null;
        try {
            $makeWebhookRequest(false, 'prj_live_1', [
                'invoice_id' => 'inv_sb_attack',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => true,
            ])->send();
        } catch (WebhookException $e) {
            $caughtEnv = $e;
        }
        $assertTrue($caughtEnv instanceof WebhookException, 'Sandbox webhook must throw WebhookException in live mode');
        $assertSame(403, $caughtEnv->getHttpStatus(), 'Expected HTTP 403 for sandbox-in-live');
        $assertSame('environment_mismatch', $caughtEnv->getProblemDetails()->getCode(), 'Expected environment_mismatch code');

        // Missing, null, integer, and string is_test -> 400 invalid_payload
        foreach ([
            'missing'   => ['invoice_id' => 'inv_1', 'project_id' => 'prj_live_1', 'status' => 'paid'],
            'null'      => ['invoice_id' => 'inv_2', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => null],
            'int_0'     => ['invoice_id' => 'inv_3', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => 0],
            'int_1'     => ['invoice_id' => 'inv_4', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => 1],
            'str_false' => ['invoice_id' => 'inv_5', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => 'false'],
            'str_true'  => ['invoice_id' => 'inv_6', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => 'true'],
        ] as $label => $badData) {
            $caughtBad = null;
            try {
                $makeWebhookRequest(false, 'prj_live_1', $badData)->send();
            } catch (WebhookException $e) {
                $caughtBad = $e;
            }
            $assertTrue($caughtBad instanceof WebhookException, "Case {$label} must throw WebhookException");
            $assertSame(400, $caughtBad->getHttpStatus(), "Case {$label} expected HTTP 400");
            $assertSame('invalid_payload', $caughtBad->getProblemDetails()->getCode(), "Case {$label} expected invalid_payload");
        }

        // Project mismatch & missing project_id when projectId configured -> 403 project_mismatch
        foreach ([
            ['invoice_id' => 'inv_p1', 'project_id' => 'prj_other', 'status' => 'paid', 'is_test' => false],
            ['invoice_id' => 'inv_p2', 'status' => 'paid', 'is_test' => false],
        ] as $badProj) {
            $caughtPrj = null;
            try {
                $makeWebhookRequest(false, 'prj_live_1', $badProj)->send();
            } catch (WebhookException $e) {
                $caughtPrj = $e;
            }
            $assertTrue($caughtPrj instanceof WebhookException, 'Project mismatch must throw WebhookException');
            $assertSame(403, $caughtPrj->getHttpStatus(), 'Expected HTTP 403 for project mismatch');
            $assertSame('project_mismatch', $caughtPrj->getProblemDetails()->getCode(), 'Expected project_mismatch code');
        }
    });

    // 3. Sandbox AcceptNotificationRequest happy path & live-in-sandbox rejection
    $runTest('accept_notification_sandbox_accepts_sandbox_and_rejects_live', static function () use ($makeWebhookRequest, $assertSame, $assertTrue): void {
        $okSb = $makeWebhookRequest(true, 'prj_sb_1', [
            'invoice_id' => 'inv_sb_ok',
            'project_id' => 'prj_sb_1',
            'status'     => 'paid',
            'is_test'    => true,
        ])->send();
        $assertSame(true, $okSb->isTest(), 'Expected isTest() === true');
        $assertSame(NotificationInterface::STATUS_COMPLETED, $okSb->getTransactionStatus(), 'Expected STATUS_COMPLETED');
        $assertSame(true, $okSb->isSuccessful(), 'Expected isSuccessful() === true');

        $caught = null;
        try {
            $makeWebhookRequest(true, 'prj_sb_1', [
                'invoice_id' => 'inv_live_in_sb',
                'project_id' => 'prj_sb_1',
                'status'     => 'paid',
                'is_test'    => false,
            ])->send();
        } catch (WebhookException $e) {
            $caught = $e;
        }
        $assertTrue($caught instanceof WebhookException, 'Live webhook in sandbox mode must throw WebhookException');
        $assertSame(403, $caught->getHttpStatus(), 'Expected HTTP 403 for live-in-sandbox');
        $assertSame('environment_mismatch', $caught->getProblemDetails()->getCode(), 'Expected environment_mismatch code');
    });

    // 4. AcceptNotificationResponse direct defense-in-depth (bypassing AcceptNotificationRequest::getData)
    $runTest('accept_notification_response_direct_fail_closed', static function () use ($assertSame): void {
        $liveReq = (new AcceptNotificationRequest())->initialize([
            'testMode'  => false,
            'projectId' => 'prj_live_1',
        ]);

        $sbInLive = new AcceptNotificationResponse($liveReq, [
            'event_id'   => 'evt_d1',
            'event_type' => 'invoice.paid',
            'data'       => ['invoice_id' => 'inv_d1', 'project_id' => 'prj_live_1', 'is_test' => true],
        ]);
        $assertSame(true, $sbInLive->isTest(), 'Direct response isTest()');
        $assertSame(NotificationInterface::STATUS_FAILED, $sbInLive->getTransactionStatus(), 'Direct sandbox-in-live must be STATUS_FAILED');
        $assertSame(false, $sbInLive->isSuccessful(), 'Direct sandbox-in-live must not be successful');
        $assertSame(false, $sbInLive->isPending(), 'Direct sandbox-in-live must not be pending');

        foreach ([
            ['invoice_id' => 'inv_d2', 'project_id' => 'prj_live_1'],
            ['invoice_id' => 'inv_d3', 'project_id' => 'prj_live_1', 'is_test' => null],
            ['invoice_id' => 'inv_d4', 'project_id' => 'prj_live_1', 'is_test' => 0],
            ['invoice_id' => 'inv_d5', 'project_id' => 'prj_live_1', 'is_test' => 'false'],
        ] as $badData) {
            $resp = new AcceptNotificationResponse($liveReq, [
                'event_id'   => 'evt_dbad',
                'event_type' => 'invoice.paid',
                'data'       => $badData,
            ]);
            $assertSame(null, $resp->isTest(), 'Non-bool/missing is_test must yield null isTest()');
            $assertSame(NotificationInterface::STATUS_FAILED, $resp->getTransactionStatus(), 'Non-bool/missing is_test must fail closed');
            $assertSame(false, $resp->isSuccessful(), 'Non-bool/missing is_test must not be successful');
        }

        $wrongPrj = new AcceptNotificationResponse($liveReq, [
            'event_id'   => 'evt_dprj',
            'event_type' => 'invoice.paid',
            'data'       => ['invoice_id' => 'inv_d6', 'project_id' => 'prj_other', 'is_test' => false],
        ]);
        $assertSame(NotificationInterface::STATUS_FAILED, $wrongPrj->getTransactionStatus(), 'Project mismatch must fail closed');
        $assertSame(false, $wrongPrj->isSuccessful(), 'Project mismatch must not be successful');

        $sbCancelledInLive = new AcceptNotificationResponse($liveReq, [
            'event_id'   => 'evt_dcancel',
            'event_type' => 'invoice.cancelled',
            'data'       => ['invoice_id' => 'inv_d7', 'project_id' => 'prj_live_1', 'is_test' => true],
        ]);
        $assertSame(false, $sbCancelledInLive->isCancelled(), 'Cross-env invoice.cancelled must not report isCancelled() === true');
        $assertSame(NotificationInterface::STATUS_FAILED, $sbCancelledInLive->getTransactionStatus(), 'Cross-env cancelled must fail closed');
    });

    // 5. FetchTransactionRequest + FetchTransactionResponse strict boolean is_test & project_id isolation
    $runTest('fetch_transaction_response_enforces_strict_is_test_and_project_id', static function () use ($buildMockClient, $buildMockResponse, $assertSame, $assertTrue, $now): void {
        $liveClient = $buildMockClient([
            $buildMockResponse(200, ['invoice_id' => 'inv_ok_paid', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => false]),
            $buildMockResponse(200, ['invoice_id' => 'inv_ok_over', 'project_id' => 'prj_live_1', 'status' => 'paid_over', 'is_test' => false]),
            $buildMockResponse(200, ['invoice_id' => 'inv_sb_paid', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => true]),
            $buildMockResponse(200, ['invoice_id' => 'inv_missing', 'project_id' => 'prj_live_1', 'status' => 'paid']),
            $buildMockResponse(200, ['invoice_id' => 'inv_null', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => null]),
            $buildMockResponse(200, ['invoice_id' => 'inv_int0', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => 0]),
            $buildMockResponse(200, ['invoice_id' => 'inv_str', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => 'false']),
            $buildMockResponse(200, ['invoice_id' => 'inv_prj', 'project_id' => 'prj_other', 'status' => 'paid', 'is_test' => false]),
            $buildMockResponse(200, ['invoice_id' => 'inv_sb_exp', 'project_id' => 'prj_live_1', 'status' => 'expired', 'is_test' => true]),
            $buildMockResponse(200, ['invoice_id' => 'inv_sb_under', 'project_id' => 'prj_live_1', 'status' => 'underpaid', 'is_test' => true]),
            $buildMockResponse(200, ['invoice_id' => 'inv_sb_open', 'project_id' => 'prj_live_1', 'status' => 'confirming', 'is_test' => true]),
        ]);

        $fetch = static function (ClientInterface $client, bool $testMode, string $apiKey, string $apiSecret, string $projectId, string $invId) use ($now): FetchTransactionResponse {
            $req = new FetchTransactionRequest($client);
            $req->initialize([
                'apiKey'               => $apiKey,
                'apiSecret'            => $apiSecret,
                'projectId'            => $projectId,
                'testMode'             => $testMode,
                'transactionReference' => $invId,
                'requestTimestamp'     => $now,
            ]);
            $res = $req->send();
            if (!$res instanceof FetchTransactionResponse) {
                throw new \RuntimeException('Expected FetchTransactionResponse');
            }

            return $res;
        };

        $r1 = $fetch($liveClient, false, 'pk_live_key', 'sk_live_secret', 'prj_live_1', 'inv_ok_paid');
        $assertSame(true, $r1->isSuccessful(), 'Matching live paid must succeed');
        $assertSame(false, $r1->isTest(), 'Matching live paid isTest() === false');

        $r2 = $fetch($liveClient, false, 'pk_live_key', 'sk_live_secret', 'prj_live_1', 'inv_ok_over');
        $assertSame(true, $r2->isSuccessful(), 'Matching live paid_over must succeed');

        $r3 = $fetch($liveClient, false, 'pk_live_key', 'sk_live_secret', 'prj_live_1', 'inv_sb_paid');
        $assertSame(false, $r3->isSuccessful(), 'Sandbox paid invoice in live mode must fail closed');
        $assertSame(false, $r3->isTerminal(), 'Sandbox paid invoice in live mode must not report isTerminal()');
        $assertSame(true, $r3->isTest(), 'Sandbox paid invoice isTest() === true');

        foreach (['inv_missing', 'inv_null', 'inv_int0', 'inv_str'] as $badId) {
            $rBad = $fetch($liveClient, false, 'pk_live_key', 'sk_live_secret', 'prj_live_1', $badId);
            $assertSame(false, $rBad->isSuccessful(), "Fetch {$badId} with missing/non-bool is_test must fail closed");
            $assertSame(false, $rBad->isTerminal(), "Fetch {$badId} must not report isTerminal()");
            $assertSame(null, $rBad->isTest(), "Fetch {$badId} isTest() must be null");
        }

        $rPrj = $fetch($liveClient, false, 'pk_live_key', 'sk_live_secret', 'prj_live_1', 'inv_prj');
        $assertSame(false, $rPrj->isSuccessful(), 'Fetch with mismatched project_id must fail closed');

        $rSbExp = $fetch($liveClient, false, 'pk_live_key', 'sk_live_secret', 'prj_live_1', 'inv_sb_exp');
        $assertSame(false, $rSbExp->isCancelled(), 'Cross-env expired fetch must not report isCancelled()');
        $assertSame(false, $rSbExp->isExpired(), 'Cross-env expired fetch must not report isExpired()');
        $assertSame(false, $rSbExp->isTerminal(), 'Cross-env expired fetch must not report isTerminal()');
        $assertSame('expired', $rSbExp->getInvoiceStatus(), 'Status remains observable');
        $assertSame(true, $rSbExp->isTest(), 'isTest() remains observable');

        $rSbUnder = $fetch($liveClient, false, 'pk_live_key', 'sk_live_secret', 'prj_live_1', 'inv_sb_under');
        $assertSame(false, $rSbUnder->isUnderpaid(), 'Cross-env underpaid fetch must not report isUnderpaid()');
        $assertSame(false, $rSbUnder->isTerminal(), 'Cross-env underpaid fetch must not report isTerminal()');

        $rSbOpen = $fetch($liveClient, false, 'pk_live_key', 'sk_live_secret', 'prj_live_1', 'inv_sb_open');
        $assertSame('confirming', $rSbOpen->getInvoiceStatus(), 'Open status must remain observable');
        $assertSame(false, $rSbOpen->isPending(), 'Cross-env open fetch must not report isPending()');

        // Sandbox client: accepts is_test: true, rejects is_test: false
        $sbClient = $buildMockClient([
            $buildMockResponse(200, ['invoice_id' => 'inv_sb_ok', 'project_id' => 'prj_sb_1', 'status' => 'paid', 'is_test' => true]),
            $buildMockResponse(200, ['invoice_id' => 'inv_live_in_sb', 'project_id' => 'prj_sb_1', 'status' => 'paid', 'is_test' => false]),
        ]);
        $rSbOk = $fetch($sbClient, true, 'pk_test_key', 'sk_test_secret', 'prj_sb_1', 'inv_sb_ok');
        $assertSame(true, $rSbOk->isSuccessful(), 'Matching sandbox paid must succeed');
        $assertSame(true, $rSbOk->isTest(), 'Matching sandbox paid isTest() === true');

        $rLiveInSb = $fetch($sbClient, true, 'pk_test_key', 'sk_test_secret', 'prj_sb_1', 'inv_live_in_sb');
        $assertSame(false, $rLiveInSb->isSuccessful(), 'Live paid invoice in sandbox mode must fail closed');
        $assertSame(false, $rLiveInSb->isTest(), 'Live paid invoice isTest() === false');
        $assertTrue($rLiveInSb->getInvoiceStatus() === 'paid', 'Status remains observable');
    });

    // 6. A10-02: Strict boolean testMode (no PHP truthy coercion on 'false') + apiKey/apiSecret parity
    $runTest('a10_02_strict_test_mode_and_credential_environment_parity', static function () use ($buildMockClient, $buildMockResponse, $secret, $now, $assertSame, $assertTrue): void {
        // Non-boolean testMode values must be rejected in AcceptNotificationRequest, FetchTransactionRequest, and Gateway::__debugInfo()
        foreach (['false', 'true', '0', '1', 0, 1] as $badMode) {
            $gw = new Gateway($buildMockClient([]));
            $gw->initialize([
                'apiKey'        => 'pk_live_key',
                'apiSecret'     => 'sk_live_secret',
                'webhookSecret' => $secret,
                'projectId'     => 'prj_live_1',
                'testMode'      => $badMode,
            ]);
            $assertSame('(invalid)', $gw->__debugInfo()['testMode'], 'Gateway::__debugInfo must mark non-bool testMode as (invalid)');

            $rawBody = json_encode([
                'event_id'    => 'evt_strict_mode',
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => $now,
                'data'        => ['invoice_id' => 'inv_1', 'project_id' => 'prj_live_1', 'is_test' => false],
            ], JSON_THROW_ON_ERROR);
            $sig = WebhookVerifier::buildSignatureHeader($secret, $now, $rawBody);

            $notifReq = new AcceptNotificationRequest();
            $notifReq->initialize([
                'webhookSecret'  => $secret,
                'projectId'      => 'prj_live_1',
                'testMode'       => $badMode,
                'httpMethod'     => 'POST',
                'headers'        => ['X-Webhook-Signature' => $sig],
                'rawBody'        => $rawBody,
                'rawQueryString' => '',
                'queryParams'    => [],
                'nowSeconds'     => $now,
            ]);
            $threwNotif = false;
            try {
                $notifReq->send();
            } catch (InvalidRequestException) {
                $threwNotif = true;
            }
            $assertTrue($threwNotif, 'AcceptNotificationRequest must reject non-bool testMode: ' . var_export($badMode, true));

            // Direct AcceptNotificationResponse & FetchTransactionResponse must fail closed on non-bool testMode
            $directNotifResp = new AcceptNotificationResponse($notifReq, [
                'event_id'   => 'evt_strict_direct',
                'event_type' => 'invoice.paid',
                'data'       => ['invoice_id' => 'inv_1', 'project_id' => 'prj_live_1', 'is_test' => true],
            ]);
            $assertSame(false, $directNotifResp->isSuccessful(), 'Direct AcceptNotificationResponse must fail closed on non-bool testMode');
            $assertSame(NotificationInterface::STATUS_FAILED, $directNotifResp->getTransactionStatus(), 'Direct AcceptNotificationResponse status must be STATUS_FAILED');

            $fetchReq = new FetchTransactionRequest($buildMockClient([]));
            $fetchReq->initialize([
                'apiKey'               => 'pk_live_key',
                'apiSecret'            => 'sk_live_secret',
                'projectId'            => 'prj_live_1',
                'testMode'             => $badMode,
                'transactionReference' => 'inv_1',
                'requestTimestamp'     => $now,
            ]);
            $threwFetch = false;
            try {
                $fetchReq->send();
            } catch (InvalidRequestException) {
                $threwFetch = true;
            }
            $assertTrue($threwFetch, 'FetchTransactionRequest must reject non-bool testMode: ' . var_export($badMode, true));

            $directFetchResp = new FetchTransactionResponse($fetchReq, [
                'invoice_id' => 'inv_1',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => true,
            ]);
            $assertSame(false, $directFetchResp->isSuccessful(), 'Direct FetchTransactionResponse must fail closed on non-bool testMode');
        }

        // Null testMode defaults cleanly to false (live)
        $nullModeBody = json_encode([
            'event_id'    => 'evt_null_mode',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => $now,
            'data'        => ['invoice_id' => 'inv_live_null', 'project_id' => 'prj_live_1', 'is_test' => false],
        ], JSON_THROW_ON_ERROR);
        $nullSig = WebhookVerifier::buildSignatureHeader($secret, $now, $nullModeBody);
        $nullReq = new AcceptNotificationRequest();
        $nullReq->initialize([
            'webhookSecret'  => $secret,
            'projectId'      => 'prj_live_1',
            'testMode'       => null,
            'httpMethod'     => 'POST',
            'headers'        => ['X-Webhook-Signature' => $nullSig],
            'rawBody'        => $nullModeBody,
            'rawQueryString' => '',
            'queryParams'    => [],
            'nowSeconds'     => $now,
        ]);
        $nullResp = $nullReq->send();
        $assertSame(true, $nullResp->isSuccessful(), 'Null testMode must default to false (live)');

        // apiKey / apiSecret prefix mismatch against testMode fails closed with 403 environment_mismatch
        $mismatchCases = [
            ['testMode' => false, 'apiKey' => 'pk_test_key', 'apiSecret' => '', 'is_test' => false],
            ['testMode' => true,  'apiKey' => 'pk_live_key', 'apiSecret' => '', 'is_test' => true],
            ['testMode' => false, 'apiKey' => '',            'apiSecret' => 'sk_test_secret', 'is_test' => false],
            ['testMode' => true,  'apiKey' => '',            'apiSecret' => 'sk_live_secret', 'is_test' => true],
            ['testMode' => false, 'apiKey' => 'wgt_invalid', 'apiSecret' => '', 'is_test' => false],
        ];
        foreach ($mismatchCases as $idx => $case) {
            $body = json_encode([
                'event_id'    => 'evt_cred_par_' . $idx,
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => $now,
                'data'        => ['invoice_id' => 'inv_p_' . $idx, 'project_id' => 'prj_live_1', 'is_test' => $case['is_test']],
            ], JSON_THROW_ON_ERROR);
            $sig = WebhookVerifier::buildSignatureHeader($secret, $now, $body);
            $req = new AcceptNotificationRequest();
            $req->initialize([
                'apiKey'         => $case['apiKey'],
                'apiSecret'      => $case['apiSecret'],
                'webhookSecret'  => $secret,
                'projectId'      => 'prj_live_1',
                'testMode'       => $case['testMode'],
                'httpMethod'     => 'POST',
                'headers'        => ['X-Webhook-Signature' => $sig],
                'rawBody'        => $body,
                'rawQueryString' => '',
                'queryParams'    => [],
                'nowSeconds'     => $now,
            ]);
            $caught = null;
            try {
                $req->send();
            } catch (WebhookException $e) {
                $caught = $e;
            }
            $assertTrue($caught instanceof WebhookException, "Mismatch credential case #{$idx} must throw WebhookException");
            $assertSame(403, $caught->getHttpStatus(), "Mismatch credential case #{$idx} must return HTTP 403");
            $assertSame('environment_mismatch', $caught->getProblemDetails()->getCode(), "Mismatch credential case #{$idx} must use environment_mismatch");

            // Direct AcceptNotificationResponse must also fail closed on credential mismatch
            $directResp = new AcceptNotificationResponse($req, [
                'event_id'   => 'evt_cred_direct_' . $idx,
                'event_type' => 'invoice.paid',
                'data'       => ['invoice_id' => 'inv_p_' . $idx, 'project_id' => 'prj_live_1', 'is_test' => $case['is_test']],
            ]);
            $assertSame(false, $directResp->isSuccessful(), "Direct AcceptNotificationResponse case #{$idx} must fail closed");
            $assertSame(NotificationInterface::STATUS_FAILED, $directResp->getTransactionStatus(), "Direct AcceptNotificationResponse case #{$idx} must be STATUS_FAILED");
        }
    });

    // 7. B9-13: CancelInvoiceRequest sends JSON {"reason": ...} + Content-Type + SHA-256 HMAC; PurchaseRequest integer customer_fee_percent
    $runTest('b9_13_cancel_invoice_json_reason_and_purchase_integer_customer_fee_percent', static function () use ($buildMockResponse, $now, $assertSame, $assertTrue): void {
        $recorded = [];
        $recordingClient = new class ($recorded, [
            $buildMockResponse(200, ['invoice_id' => 'inv_74BPZFhr9qy9Uz2fbRkdJX', 'status' => 'cancelled']),
            $buildMockResponse(200, ['invoice_id' => 'inv_74BPZFhr9qy9Uz2fbRkdJX', 'status' => 'cancelled']),
            $buildMockResponse(201, [
                'invoice_id'  => 'inv_fee_int_1',
                'project_id'  => 'prj_1',
                'status'      => 'awaiting_client',
                'is_test'     => true,
                'payment_url' => 'https://checkout.paymos.io/invoice/inv_fee_int_1',
            ]),
        ]) implements ClientInterface {
            /** @var list<array{method:string, uri:string, headers:array<string, string>, body:?string}> */
            private array $recorded;
            /** @var list<ResponseInterface> */
            private array $queue;

            /**
             * @param list<array{method:string, uri:string, headers:array<string, string>, body:?string}> $recorded
             * @param list<ResponseInterface>                                                           $queue
             */
            public function __construct(array &$recorded, array $queue)
            {
                $this->recorded = &$recorded;
                $this->queue = $queue;
            }

            public function request($method, $uri, array $headers = [], $body = null, $protocolVersion = '1.1'): ResponseInterface
            {
                $this->recorded[] = [
                    'method'  => (string) $method,
                    'uri'     => (string) $uri,
                    'headers' => $headers,
                    'body'    => is_string($body) ? $body : null,
                ];

                return array_shift($this->queue);
            }
        };

        // 7a. CancelInvoiceRequest without explicit reason sends default JSON {"reason":"Cancelled by merchant"}
        $cancelDefault = new CancelInvoiceRequest($recordingClient);
        $cancelDefault->initialize([
            'apiKey'               => 'pk_test_key',
            'apiSecret'            => 'sk_test_secret',
            'testMode'             => true,
            'transactionReference' => 'inv_74BPZFhr9qy9Uz2fbRkdJX',
            'requestTimestamp'     => $now,
        ]);
        $cancelDefaultRes = $cancelDefault->send();
        $assertTrue($cancelDefaultRes instanceof CancelInvoiceResponse, 'Expected CancelInvoiceResponse');
        $assertSame(true, $cancelDefaultRes->isCancelled(), 'Expected default cancel to succeed');
        $expectedDefaultBody = '{"reason":"Cancelled by merchant"}';
        $assertSame($expectedDefaultBody, $recorded[0]['body'], 'Default cancel must send JSON reason body');
        $assertSame('application/json; charset=utf-8', $recorded[0]['headers']['Content-Type'] ?? null, 'Default cancel must send JSON Content-Type');
        $expectedSigned = Signer::signRequest(
            'pk_test_key',
            'sk_test_secret',
            $now,
            'POST',
            '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
            '',
            $expectedDefaultBody,
            Catalog::API_BASE_URL,
            false,
            true
        );
        $assertSame($expectedSigned['authorization'], $recorded[0]['headers']['Authorization'] ?? null, 'Default cancel HMAC signature must match JSON body SHA-256');

        // 7b. CancelInvoiceRequest with explicit custom reason
        $cancelCustom = new CancelInvoiceRequest($recordingClient);
        $cancelCustom->initialize([
            'apiKey'               => 'pk_test_key',
            'apiSecret'            => 'sk_test_secret',
            'testMode'             => true,
            'transactionReference' => 'inv_74BPZFhr9qy9Uz2fbRkdJX',
            'reason'               => 'Customer changed mind',
            'requestTimestamp'     => $now,
        ]);
        $assertSame('Customer changed mind', $cancelCustom->getReason(), 'getReason() must return configured reason');
        $cancelCustom->send();
        $assertSame('{"reason":"Customer changed mind"}', $recorded[1]['body'], 'Custom cancel must send JSON custom reason');
        $assertSame('application/json; charset=utf-8', $recorded[1]['headers']['Content-Type'] ?? null, 'Custom cancel must send JSON Content-Type');

        // 7c. CancelInvoiceRequest rejects blank, control-char, >500-char, credential-bearing, and non-string reasons
        foreach (['', '   ', "bad\nreason", str_repeat('x', 501), 'sk_test_secret_leak', 123] as $badReason) {
            $badCancel = new CancelInvoiceRequest($recordingClient);
            $badCancel->initialize([
                'apiKey'               => 'pk_test_key',
                'apiSecret'            => 'sk_test_secret',
                'testMode'             => true,
                'transactionReference' => 'inv_74BPZFhr9qy9Uz2fbRkdJX',
                'reason'               => $badReason,
            ]);
            $threw = false;
            try {
                $badCancel->getData();
            } catch (InvalidRequestException) {
                $threw = true;
            }
            $assertTrue($threw, 'CancelInvoiceRequest must reject invalid reason: ' . var_export($badReason, true));
        }

        // 7d. PurchaseRequest validates customer_fee_percent strictly as integer 0..100 and serializes as JSON int
        $purchase = new PurchaseRequest($recordingClient);
        $purchase->initialize([
            'apiKey'             => 'pk_test_key',
            'apiSecret'          => 'sk_test_secret',
            'projectId'          => 'prj_1',
            'testMode'           => true,
            'amount'             => '25.00',
            'currency'           => 'USD',
            'customerFeePercent' => '50',
            'requestTimestamp'   => $now,
        ]);
        $purchaseData = $purchase->getData();
        $assertSame(50, $purchaseData['customer_fee_percent'], 'customer_fee_percent must be strict PHP int');
        $purchaseRes = $purchase->send();
        $assertTrue($purchaseRes instanceof PurchaseResponse, 'Expected PurchaseResponse');
        $assertTrue(str_contains((string) $recorded[2]['body'], '"customer_fee_percent":50'), 'Wire JSON must serialize customer_fee_percent as JSON integer (not string)');
        $assertTrue(!str_contains((string) $recorded[2]['body'], '"customer_fee_percent":"50"'), 'Wire JSON must NOT quote customer_fee_percent');

        foreach ([['0', 0], ['50', 50], ['100', 100], [0, 0], [50, 50], [100, 100]] as [$in, $out]) {
            $p = new PurchaseRequest($recordingClient);
            $p->initialize(['projectId' => 'prj_1', 'amount' => '10.00', 'currency' => 'USD', 'customerFeePercent' => $in]);
            $assertSame($out, $p->getData()['customer_fee_percent'], 'Boundary integer customer_fee_percent must succeed');
        }

        foreach ([' 50 ', '', '05', '12.5', '100.00', '101', '-1', -1, 101, 12.5, 50.0, true, false, INF, NAN] as $badFee) {
            $p = new PurchaseRequest($recordingClient);
            $p->initialize(['projectId' => 'prj_1', 'amount' => '10.00', 'currency' => 'USD', 'customerFeePercent' => $badFee]);
            $threw = false;
            try {
                $p->getData();
            } catch (InvalidRequestException) {
                $threw = true;
            }
            $assertTrue($threw, 'PurchaseRequest must reject non-integer/out-of-range customer_fee_percent: ' . var_export($badFee, true));
        }
    });

    echo "\nSummary: {$passed} passed, {$failed} failed (" . ($passed + $failed) . " total)\n";
    exit($failed === 0 ? 0 : 1);
}
