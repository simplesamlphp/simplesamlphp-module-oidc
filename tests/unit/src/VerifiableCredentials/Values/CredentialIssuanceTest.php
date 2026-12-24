<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials\Values;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialIssuance;

#[CoversClass(CredentialIssuance::class)]
class CredentialIssuanceTest extends TestCase
{
    public function testHoldsWhatItWasGiven(): void
    {
        $issuance = new CredentialIssuance(
            'configuration_id',
            ['format' => 'dc+sd-jwt'],
            'dc+sd-jwt',
            'user_id',
            ['givenName' => ['John']],
            [null],
        );

        $this->assertSame('configuration_id', $issuance->getCredentialConfigurationId());
        $this->assertSame(['format' => 'dc+sd-jwt'], $issuance->getCredentialConfiguration());
        $this->assertSame('dc+sd-jwt', $issuance->getFormat());
        $this->assertSame('user_id', $issuance->getUserId());
        $this->assertSame(['givenName' => ['John']], $issuance->getUserAttributes());
        $this->assertSame([null], $issuance->getValidatedProofs());
    }
}
