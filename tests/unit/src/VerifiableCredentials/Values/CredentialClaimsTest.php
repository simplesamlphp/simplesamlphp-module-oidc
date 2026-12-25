<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials\Values;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaim;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaims;

#[CoversClass(CredentialClaims::class)]
#[CoversClass(CredentialClaim::class)]
class CredentialClaimsTest extends TestCase
{
    public function testMakesAnObjectOfItsClaims(): void
    {
        $sut = new CredentialClaims([
            new CredentialClaim(['address', 'place', 'city'], 'Zagreb'),
            new CredentialClaim(['name'], 'Ana'),
            new CredentialClaim(['address', 'country'], 'HR'),
            new CredentialClaim(['address', 'place', 'codes'], ['1', '2']),
        ]);

        // In the order the first claim in each was written.
        $this->assertSame(
            ['address' => ['place' => ['city' => 'Zagreb', 'codes' => ['1', '2']], 'country' => 'HR'], 'name' => 'Ana'],
            $sut->toArray(),
        );
        $this->assertSame([], (new CredentialClaims([]))->toArray());
    }


    /**
     * An object is one in JSON too, whatever its members are named.
     */
    public function testKeepsAnObjectWhoseNamesRunLikeIndexes(): void
    {
        $sut = new CredentialClaims([
            new CredentialClaim(['a', '0', '0'], 'x'),
            new CredentialClaim(['a', '1'], ['y']),
            new CredentialClaim(['b', '1'], 'z'),
            new CredentialClaim(['c', "\0nul"], 'n'),
        ]);

        $this->assertSame(
            '{"a":{"0":{"0":"x"},"1":["y"]},"b":{"1":"z"},"c":{"\u0000nul":"n"}}',
            json_encode($sut->toArray(), JSON_THROW_ON_ERROR),
        );
    }


    public function testJoinsTheClaimsOfTwo(): void
    {
        $name = new CredentialClaim(['name'], 'Ana');
        $issuer = new CredentialClaim(['iss'], '');
        $sut = new CredentialClaims([$name]);

        $this->assertSame([$name, $issuer], $sut->with(new CredentialClaims([$issuer]))->all());
        $this->assertSame([$name], $sut->all());
    }
}
