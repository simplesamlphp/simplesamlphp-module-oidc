<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials\Values;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\Codebooks\VciIssuerIdentifierModeEnum;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\IssuedCredentials;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciIssuerIdentity;

#[CoversClass(IssuedCredentials::class)]
class IssuedCredentialsTest extends TestCase
{
    public function testHoldsWhatItWasGiven(): void
    {
        $issuerIdentity = new VciIssuerIdentity(VciIssuerIdentifierModeEnum::Https, 'https://example.org', 'key-id');
        $issued = new IssuedCredentials(['one', 'two'], ['id-of-two'], $issuerIdentity);

        $this->assertSame(['one', 'two'], $issued->getCredentials());
        $this->assertSame(['id-of-two'], $issued->getStatusBackedCredentialIds());
        $this->assertSame($issuerIdentity, $issued->getIssuerIdentity());
    }


    public function testCredentialsNeedNeitherAStatusNorAnIssuerIdentity(): void
    {
        $issued = new IssuedCredentials(['one']);

        $this->assertSame([], $issued->getStatusBackedCredentialIds());
        $this->assertNull($issued->getIssuerIdentity());
    }
}
