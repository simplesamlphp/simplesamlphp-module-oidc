<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Exceptions;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\Exceptions\CredentialIssuanceException;

#[CoversClass(CredentialIssuanceException::class)]
class CredentialIssuanceExceptionTest extends TestCase
{
    public function testCarriesWhatTheWalletIsAnswered(): void
    {
        $exception = new CredentialIssuanceException('credential_request_denied', 'No value for a claim.', 400);

        $this->assertSame('credential_request_denied', $exception->getErrorCode());
        $this->assertSame('No value for a claim.', $exception->getMessage());
        $this->assertSame(400, $exception->getHttpStatusCode());
    }
}
