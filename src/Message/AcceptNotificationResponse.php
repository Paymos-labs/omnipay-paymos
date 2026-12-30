<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Message;

use Omnipay\Common\Message\NotificationInterface;
use Omnipay\Paymos\Support\Catalog;

/**
 * Verified Paymos webhook notification implementing Omnipay's NotificationInterface.
 *
 * Strictly maps all 18 canonical Paymos webhook events:
 * - STATUS_COMPLETED:
 *     invoice.paid, invoice.paid_over, payment_channel.deposit.confirmed, withdrawal.completed
 * - STATUS_PENDING:
 *     invoice.awaiting_payment, invoice.confirming, invoice.underpaid_waiting,
 *     invoice.paid_late (late payment after closure — manual review required, never auto-completed),
 *     payment_channel.deposit.confirming, withdrawal.created, withdrawal.processing
 * - STATUS_FAILED:
 *     invoice.underpaid, invoice.expired, invoice.cancelled,
 *     payment_channel.deposit.reorged, withdrawal.failed, withdrawal.cancelled,
 *     withdrawal.completion_rewound
 */
final class AcceptNotificationResponse extends AbstractPaymosResponse implements NotificationInterface
{
    private const EVENT_STATUS_MAP = [
        // Invoice (9)
        'invoice.awaiting_payment'           => NotificationInterface::STATUS_PENDING,
        'invoice.confirming'                 => NotificationInterface::STATUS_PENDING,
        'invoice.underpaid_waiting'          => NotificationInterface::STATUS_PENDING,
        'invoice.paid'                       => NotificationInterface::STATUS_COMPLETED,
        'invoice.paid_over'                  => NotificationInterface::STATUS_COMPLETED,
        'invoice.underpaid'                  => NotificationInterface::STATUS_FAILED,
        'invoice.expired'                    => NotificationInterface::STATUS_FAILED,
        'invoice.cancelled'                  => NotificationInterface::STATUS_FAILED,
        'invoice.paid_late'                  => NotificationInterface::STATUS_PENDING,
        // Payment channel (3)
        'payment_channel.deposit.confirming' => NotificationInterface::STATUS_PENDING,
        'payment_channel.deposit.confirmed'  => NotificationInterface::STATUS_COMPLETED,
        'payment_channel.deposit.reorged'    => NotificationInterface::STATUS_FAILED,
        // Withdrawal & refund (6)
        'withdrawal.created'                 => NotificationInterface::STATUS_PENDING,
        'withdrawal.processing'              => NotificationInterface::STATUS_PENDING,
        'withdrawal.completed'               => NotificationInterface::STATUS_COMPLETED,
        'withdrawal.failed'                  => NotificationInterface::STATUS_FAILED,
        'withdrawal.cancelled'               => NotificationInterface::STATUS_FAILED,
        'withdrawal.completion_rewound'      => NotificationInterface::STATUS_FAILED,
    ];

    public function getEventId(): ?string
    {
        return isset($this->data['event_id']) && is_string($this->data['event_id'])
            ? $this->data['event_id']
            : null;
    }

    public function getEventType(): ?string
    {
        return isset($this->data['event_type']) && is_string($this->data['event_type'])
            ? $this->data['event_type']
            : null;
    }

    public function getVersion(): ?int
    {
        return isset($this->data['version']) && is_int($this->data['version'])
            ? $this->data['version']
            : null;
    }

    public function getOccurredAt(): ?int
    {
        return isset($this->data['occurred_at']) && is_int($this->data['occurred_at'])
            ? $this->data['occurred_at']
            : null;
    }

    /**
     * Return the verified event `data` object preserving JSON null values.
     *
     * @return array<string, mixed>
     */
    public function getEventData(): array
    {
        return isset($this->data['data']) && is_array($this->data['data'])
            ? $this->data['data']
            : [];
    }

    public function isKnownEventType(): bool
    {
        return Catalog::isWebhookEvent($this->getEventType());
    }

    public function isPaidLate(): bool
    {
        return $this->getEventType() === 'invoice.paid_late';
    }

    public function isTest(): ?bool
    {
        $eventData = $this->getEventData();

        return array_key_exists('is_test', $eventData) && is_bool($eventData['is_test'])
            ? $eventData['is_test']
            : null;
    }

    public function getInvoiceId(): ?string
    {
        $eventData = $this->getEventData();

        return isset($eventData['invoice_id']) && is_string($eventData['invoice_id']) && $eventData['invoice_id'] !== ''
            ? $eventData['invoice_id']
            : null;
    }

    public function isRefund(): bool
    {
        $eventType = $this->getEventType();
        if ($eventType === null || !str_starts_with($eventType, 'withdrawal.')) {
            return false;
        }
        $eventData = $this->getEventData();
        if (($eventData['type'] ?? null) === 'refund') {
            return true;
        }

        return isset($eventData['invoice_id']) && is_string($eventData['invoice_id']) && $eventData['invoice_id'] !== '';
    }

    public function getTransactionReference(): ?string
    {
        $eventType = $this->getEventType();
        $eventData = $this->getEventData();

        if ($eventType !== null && str_starts_with($eventType, 'withdrawal.')) {
            $fields = ['withdrawal_id', 'invoice_id', 'id'];
        } elseif ($eventType !== null && str_starts_with($eventType, 'payment_channel.')) {
            $fields = ['id', 'invoice_id', 'withdrawal_id'];
        } else {
            $fields = ['invoice_id', 'withdrawal_id', 'id'];
        }

        foreach ($fields as $field) {
            if (isset($eventData[$field]) && is_string($eventData[$field]) && $eventData[$field] !== '') {
                return $eventData[$field];
            }
        }

        return null;
    }

    public function getTransactionStatus(): string
    {
        if (!$this->hasMatchingEnvironment()) {
            return NotificationInterface::STATUS_FAILED;
        }

        $eventType = $this->getEventType();
        if ($eventType !== null && isset(self::EVENT_STATUS_MAP[$eventType])) {
            return self::EVENT_STATUS_MAP[$eventType];
        }

        return NotificationInterface::STATUS_PENDING;
    }

    public function isSuccessful(): bool
    {
        if (!$this->hasMatchingEnvironment()) {
            return false;
        }

        return $this->getTransactionStatus() === NotificationInterface::STATUS_COMPLETED;
    }

    public function isPending(): bool
    {
        return $this->getTransactionStatus() === NotificationInterface::STATUS_PENDING;
    }

    public function isCancelled(): bool
    {
        if (!$this->hasMatchingEnvironment()) {
            return false;
        }

        return in_array($this->getEventType(), ['invoice.cancelled', 'invoice.expired', 'withdrawal.cancelled'], true);
    }

    public function getMessage(): string
    {
        if (!$this->hasMatchingEnvironment()) {
            return 'Paymos webhook event failed environment or project validation.';
        }

        $eventType = $this->getEventType();
        if ($eventType === 'invoice.paid_late') {
            return 'Paymos reported a late payment after invoice closure (manual review required).';
        }
        if ($eventType !== null && $this->isKnownEventType()) {
            return "Verified Paymos webhook event: {$eventType}.";
        }

        return 'Verified Paymos webhook event.';
    }

    private function hasMatchingEnvironment(): bool
    {
        $isTest = $this->isTest();
        if ($isTest === null) {
            return false;
        }

        $request = $this->getRequest();
        if ($request instanceof AbstractPaymosRequest) {
            try {
                $expectedTestMode = $request->requireStrictTestMode();
            } catch (\Throwable) {
                return false;
            }
            if (!$request->hasConsistentCredentialEnvironment($expectedTestMode)) {
                return false;
            }
        } elseif (method_exists($request, 'getTestMode')) {
            $rawTestMode = $request->getTestMode();
            if ($rawTestMode === null) {
                $expectedTestMode = false;
            } elseif (is_bool($rawTestMode)) {
                $expectedTestMode = $rawTestMode;
            } else {
                return false;
            }
        } else {
            return false;
        }

        if ($isTest !== $expectedTestMode) {
            return false;
        }

        if (method_exists($request, 'getProjectId')) {
            $configuredProjectId = trim((string) $request->getProjectId());
            if ($configuredProjectId !== '') {
                $eventData = $this->getEventData();
                $eventProjectId = $eventData['project_id'] ?? null;
                if (!is_string($eventProjectId) || $eventProjectId !== $configuredProjectId) {
                    return false;
                }
            }
        }

        return true;
    }
}
