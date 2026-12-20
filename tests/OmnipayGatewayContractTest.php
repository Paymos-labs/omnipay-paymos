<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Tests;

use Omnipay\Paymos\Gateway;
use Omnipay\Tests\GatewayTestCase;

/**
 * Runs the official omnipay/tests GatewayTestCase suite against Omnipay\Paymos\Gateway.
 */
final class OmnipayGatewayContractTest extends GatewayTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        $this->gateway = new Gateway($this->getHttpClient(), $this->getHttpRequest());
    }
}
