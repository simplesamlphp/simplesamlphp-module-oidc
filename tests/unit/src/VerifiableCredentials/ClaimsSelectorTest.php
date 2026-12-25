<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials;

use Iterator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\VerifiableCredentials\ClaimsSelector;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\ClaimsSelection;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaim;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaims;

#[CoversClass(ClaimsSelector::class)]
class ClaimsSelectorTest extends TestCase
{
    public function testReadsWhatADetailSelects(): void
    {
        $selection = (new ClaimsSelector())->selectionOf(['claims' => [
            ['path' => ['given_name']],
            ['path' => ['roles', null], 'mandatory' => true],
            ['path' => ['address', '0', 0], 'mandatory' => false],
        ]]);

        $this->assertInstanceOf(ClaimsSelection::class, $selection);
        $this->assertSame([['roles', null], ['given_name'], ['address', '0', 0]], $selection->getPaths());
        $this->assertSame([['roles', null]], $selection->getMandatoryPaths());
    }


    /**
     * A detail without claims asks for all of them, which one with claims that can't be read must not be taken for.
     */
    public function testTellsADetailWithoutClaimsFromOneWhichSelectsNothing(): void
    {
        $sut = new ClaimsSelector();

        $this->assertNull($sut->selectionOf(['type' => 'openid_credential']));

        foreach ([null, 'given_name', [], ['x'], [['path' => 'x']], [['path' => []]], [['path' => [1.5]]]] as $claims) {
            $this->assertSame([], $sut->selectionOf(['claims' => $claims])?->getPaths());
        }
    }


    #[DataProvider('pairsOfDetails')]
    public function testTellsWhetherTwoDetailsSelectTheSame(array $detail, array $other, bool $isSame): void
    {
        $sut = new ClaimsSelector();

        $this->assertSame($isSame, $sut->fingerprintOf($detail) === $sut->fingerprintOf($other));
    }


    public static function pairsOfDetails(): Iterator
    {
        $a = ['path' => ['a']];
        $b = ['path' => ['b']];

        yield 'none has claims' => [['x' => 1], ['x' => 2], true];
        yield 'one has claims' => [[], ['claims' => [$a]], false];
        yield 'the same, in another order' => [['claims' => [$a, $b]], ['claims' => [$b, $a]], true];
        yield 'an explicit default' => [['claims' => [$a]], ['claims' => [[...$a, 'mandatory' => false]]], true];
        yield 'mandatory in one' => [['claims' => [$a]], ['claims' => [[...$a, 'mandatory' => true]]], false];
        yield 'other claims' => [['claims' => [$a]], ['claims' => [$b]], false];
    }


    #[DataProvider('heldDetails')]
    public function testHoldsADetailToTheAuthorizedOne(array $requested, array $authorized, ?array $held): void
    {
        $this->assertSame($held, (new ClaimsSelector())->hold($requested, $authorized));
    }


    public static function heldDetails(): Iterator
    {
        $address = ['claims' => [['path' => ['address']]]];
        $locality = ['claims' => [['path' => ['address', 'locality'], 'mandatory' => true]]];

        yield 'none selects' => [['id' => 1], ['id' => 2], ['id' => 1]];
        yield 'only the request selects' => [['id' => 1, ...$address], [], ['id' => 1, ...$address]];
        yield 'only the authorization selected' => [['id' => 1], ['id' => 2, ...$address], ['id' => 1, ...$address]];
        yield 'the request selects less' => [$locality, $address, $locality];
        yield 'the request selects more' => [$address, $locality, null];
        yield 'the request selects something else' => [['claims' => [['path' => ['mail']]]], $address, null];
    }


    /**
     * @param list<string> $kept
     */
    #[DataProvider('selections')]
    public function testKeepsWhatIsSelectedOrMandatory(array $optional, array $mandatory, array $kept): void
    {
        $claims = (new ClaimsSelector())->select(
            $this->claims(),
            $mandatory,
            new ClaimsSelection($optional, []),
        );

        $this->assertSame(
            $kept,
            array_map(static fn(CredentialClaim $claim): string => implode('.', $claim->getLocation()), $claims->all()),
        );
    }


    public static function selections(): Iterator
    {
        $address = ['address.locality', 'address.country'];

        yield 'nothing' => [[], [], []];
        yield 'a claim' => [[['mail']], [], ['mail']];
        yield 'an object, with everything in it' => [[['address']], [], $address];
        yield 'one member of an object' => [[['address', 'country']], [], ['address.country']];
        yield 'a claim there is not' => [[['phone']], [], []];
        yield 'an array' => [[['roles']], [], ['roles']];
        yield 'every element of an array' => [[['roles', null]], [], ['roles']];
        yield 'each element of an array' => [[['roles', 0], ['roles', 1], ['roles', 2]], [], ['roles']];
        // The two equal ones are two elements all the same.
        yield 'all elements but one' => [[['roles', 0], ['roles', 1]], [], []];
        yield 'one element twice, and another' => [[['roles', 0], ['roles', 0], ['roles', 1]], [], []];
        yield 'an element there is not' => [[['roles', 0], ['roles', 1], ['roles', 9], ['mail']], [], ['mail']];
        yield 'an element of a string' => [[['mail', 0]], [], []];
        yield 'the elements of an empty array' => [[['none', null]], [], []];
        yield 'an empty array' => [[['none']], [], ['none']];
        yield 'a member named like an index' => [[['numbered', '0']], [], ['numbered.0']];
        yield 'an index like a member name' => [[['numbered', 0]], [], []];

        yield 'a mandatory claim not selected' => [[['mail']], [['roles']], ['mail', 'roles']];
        yield 'a mandatory element, with its array' => [[], [['roles', 1]], ['roles']];
        yield 'a mandatory object, with everything in it' => [[], [['address']], $address];
        yield 'a mandatory member of an object' => [[['mail']], [['address', 'country']], ['mail', 'address.country']];
        yield 'a mandatory claim there is not' => [[], [['phone']], []];
    }


    public function testKeepsEverythingWithoutASelection(): void
    {
        $claims = $this->claims();

        $this->assertSame($claims, (new ClaimsSelector())->select($claims, [['mail']], null));
    }


    protected function claims(): CredentialClaims
    {
        return new CredentialClaims([
            new CredentialClaim(['mail'], 'ana@example.org'),
            new CredentialClaim(['address', 'locality'], 'Zagreb'),
            new CredentialClaim(['address', 'country'], 'HR'),
            new CredentialClaim(['roles'], ['staff', 'member', 'staff']),
            new CredentialClaim(['none'], []),
            new CredentialClaim(['numbered', '0'], 'zero'),
        ]);
    }
}
