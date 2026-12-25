<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials;

use Iterator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\VerifiableCredentials\CredentialClaimFinder;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaim;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaims;

#[CoversClass(CredentialClaimFinder::class)]
class CredentialClaimFinderTest extends TestCase
{
    #[DataProvider('claimsPathPointers')]
    public function testTellsWhetherAPointerSelectsAnything(array $claimPath, bool $has): void
    {
        $claims = new CredentialClaims([
            new CredentialClaim(['person', 'name'], 'Ana'),
            new CredentialClaim(['roles'], ['staff', 'member']),
            new CredentialClaim(['nothing'], null),
            new CredentialClaim(['none'], []),
            new CredentialClaim(['numbered', '0'], 'zero'),
        ]);

        $this->assertSame($has, (new CredentialClaimFinder())->has($claims, $claimPath));
    }


    public function testFindsWhereWhatIsSelectedIs(): void
    {
        $sut = new CredentialClaimFinder();
        $claims = new CredentialClaims([
            new CredentialClaim(['roles'], ['staff', 'staff']),
            new CredentialClaim(['numbered', '0'], 'zero'),
        ]);

        $this->assertSame([['roles', 0], ['roles', 1]], $sut->find($claims, ['roles', null]));
        $this->assertSame([['numbered', '0']], $sut->find($claims, ['numbered', '0']));
        $this->assertSame([], $sut->find($claims, ['mail']));
        $this->assertSame([], $sut->find($claims, []));
    }


    /**
     * PHP makes a list of the claims "0" and "1", which are members of the credential all the same.
     */
    public function testTakesClaimsNamedLikeIndexesForMembersOfTheCredential(): void
    {
        $sut = new CredentialClaimFinder();
        $claims = new CredentialClaims([new CredentialClaim(['0'], 'zero'), new CredentialClaim(['1'], 'one')]);

        $this->assertTrue($sut->has($claims, ['1']));
        $this->assertFalse($sut->has($claims, [1]));
        $this->assertFalse($sut->has($claims, [null]));
        $this->assertFalse($sut->has(new CredentialClaims([]), ['0']));
    }


    public static function claimsPathPointers(): Iterator
    {
        yield 'a claim' => [['person', 'name'], true];
        yield 'an object' => [['person'], true];
        yield 'an array' => [['roles'], true];
        yield 'every element' => [['roles', null], true];
        yield 'one element' => [['roles', 1], true];
        yield 'an element it does not have' => [['roles', 2], false];
        yield 'a member of an array' => [['roles', 'staff'], false];
        yield 'an element of an object' => [['person', 0], false];
        yield 'an element of a string' => [['person', 'name', 0], false];
        yield 'a claim it does not have' => [['mail'], false];
        yield 'a claim which is null' => [['nothing'], true];
        yield 'an empty array' => [['none'], true];
        yield 'the elements of an empty array' => [['none', null], false];
        yield 'a name which looks like a number' => [['numbered', '0'], true];
        yield 'an index in place of that name' => [['numbered', 0], false];
        yield 'an empty pointer' => [[], false];
        yield 'a pointer with something else in it' => [['roles', true], false];
    }
}
