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
                return (bool) $this->getParameter('testMode');
            }

            public function setTestMode($value)
            {
                return $this->setParameter('testMode', (bool) $value);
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
    use Omnipay\Common\Http\ClientInterface;
    use Omnipay\Common\Message\NotificationInterface;
    use Omnipay\Paymos\Exception\WebhookException;
    use Omnipay\Paymos\Message\AcceptNotificationRequest;
    use Omnipay\Paymos\Message\AcceptNotificationResponse;
    use Omnipay\Paymos\Message\FetchTransactionRequest;
    use Omnipay\Paymos\Message\FetchTransactionResponse;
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

    echo "\nSummary: {$passed} passed, {$failed} failed (" . ($passed + $failed) . " total)\n";
    exit($failed === 0 ? 0 : 1);
}
