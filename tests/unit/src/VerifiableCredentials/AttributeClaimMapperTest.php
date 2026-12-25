<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials;

use Iterator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\Exceptions\OidcException;
use SimpleSAML\Module\oidc\VerifiableCredentials\AttributeClaimMapper;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\AttributeClaimMapping;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialClaim;

#[CoversClass(AttributeClaimMapper::class)]
#[CoversClass(AttributeClaimMapping::class)]
class AttributeClaimMapperTest extends TestCase
{
    protected const string SD_JWT_VC = 'dc+sd-jwt';

    protected const string DATA_MODEL_SD_JWT = 'vc+sd-jwt';

    protected const string JWT = 'jwt_vc_json';


    protected function sut(): AttributeClaimMapper
    {
        return new AttributeClaimMapper();
    }


    protected function mapping(
        mixed $target,
        array $claimPaths = [],
        string $format = self::SD_JWT_VC,
    ): AttributeClaimMapping {
        $mappings = $this->sut()->read($format, $claimPaths, [['attribute' => $target]]);
        $this->assertCount(1, $mappings);

        return $mappings[0];
    }


    #[DataProvider('entriesOfAMapping')]
    public function testNamesAnEntryWhichCanNotBeRead(mixed $attributeMap, ?string $fault): void
    {
        $this->assertSame($fault, $this->sut()->findFaultInEntries($attributeMap));
    }


    public static function entriesOfAMapping(): Iterator
    {
        $example = ', which has to be an attribute with a path, such as ["mail" => ["email"]].';

        yield 'none' => [[], null];
        yield 'usable ones' => [[['mail' => ['email']], 'a name of its own' => ['sn' => ['family_name']]], null];
        yield 'no list' => ['mail', 'It is not a list of entries, each of' . $example];
        yield 'an entry without the brackets around it' => [
            [['mail' => ['email']], 'givenName' => ['given_name']],
            'Entry 2 names no attribute' . $example,
        ];
        yield 'a string' => [['mail'], 'Entry 1 names no attribute' . $example];
        yield 'an empty entry' => [[[]], 'Entry 1 names no attribute' . $example];
    }


    /**
     * A path which is none describes no claim, and so admits no mapping.
     */
    public function testAnEmptyDescriptionAdmitsNothing(): void
    {
        $this->assertFalse($this->mapping(['name'], [[]])->isEffective());
    }


    public function testReadsTheEntriesOfAMapping(): void
    {
        $mappings = $this->sut()->read(self::SD_JWT_VC, [['given_name']], [
            ['givenName' => ['given_name']],
            'not an entry',
            [],
            [['a path without an attribute']],
            ['mail' => ['email'], 'sn' => ['family_name']],
        ]);

        $this->assertSame(['givenName', 'mail'], array_map(
            static fn(AttributeClaimMapping $mapping): string => $mapping->getAttributeName(),
            $mappings,
        ));
        $this->assertSame([['given_name'], ['email']], array_map(
            static fn(AttributeClaimMapping $mapping): mixed => $mapping->getTarget(),
            $mappings,
        ));
        $this->assertSame([true, false], array_map(
            static fn(AttributeClaimMapping $mapping): bool => $mapping->isEffective(),
            $mappings,
        ));
        // Only the first pair of an entry counts.
        $this->assertSame([false, true], array_map(
            static fn(AttributeClaimMapping $mapping): bool => $mapping->hasOtherPairs(),
            $mappings,
        ));
    }


    /**
     * @param array<list<mixed>> $claimPaths
     */
    #[DataProvider('descriptionsOfAClaim')]
    public function testTellsWhetherTheConfigurationDescribesWhatIsWritten(
        array $claimPaths,
        bool $isDeclared,
        bool $isList,
    ): void {
        $mapping = $this->mapping(['person', 'roles'], $claimPaths);

        $this->assertSame($isDeclared, $mapping->isDeclared());
        $this->assertSame($isDeclared, $mapping->isEffective());
        $this->assertSame($isList, $mapping->isList());
    }


    public static function descriptionsOfAClaim(): Iterator
    {
        yield 'none' => [[], false, false];
        yield 'the claim' => [[['person', 'roles']], true, false];
        yield 'one around it' => [[['person']], true, false];
        yield 'every element of it' => [[['person', 'roles', null]], true, true];
        yield 'one element of it' => [[['person', 'roles', 0]], false, true];
        yield 'it and one element of it' => [[['person', 'roles', 0], ['person', 'roles']], true, true];
        yield 'a member of it' => [[['person', 'roles', 'first']], false, false];
        yield 'a member whose name is a number' => [[['person', 'roles', '0']], false, false];
        yield 'something in an element of it' => [[['person', 'roles', null, 'name']], false, false];
        yield 'every element of what is around it' => [[['person', null]], false, false];
        yield 'another one' => [[['person', 'name'], ['roles']], false, false];
    }


    /**
     * @param list<string> $target
     * @param ?list<string> $location
     */
    #[DataProvider('locationsOfPaths')]
    public function testLocatesAPathInACredential(string $format, array $target, ?array $location): void
    {
        $this->assertSame($location, $this->mapping($target, format: $format)->getLocation());
    }


    public static function locationsOfPaths(): Iterator
    {
        yield 'SD-JWT VC' => [self::SD_JWT_VC, ['name'], ['name']];
        yield 'SD-JWT VC, no subject to go into' => [
            self::SD_JWT_VC,
            ['credentialSubject', 'name'],
            ['credentialSubject', 'name'],
        ];
        yield 'SD-JWT of the data model, shorthand' => [
            self::DATA_MODEL_SD_JWT,
            ['name', 'first'],
            ['credentialSubject', 'name', 'first'],
        ];
        yield 'SD-JWT of the data model, in full' => [
            self::DATA_MODEL_SD_JWT,
            ['credentialSubject', 'name'],
            ['credentialSubject', 'name'],
        ];
        yield 'JWT, in full' => [self::JWT, ['credentialSubject', 'name'], ['credentialSubject', 'name']];
        yield 'JWT, no shorthand' => [self::JWT, ['name'], null];
        yield 'another format' => ['mso_mdoc', ['name'], null];
    }


    /**
     * A description is of an actual path, so the shorthand of a mapping is none.
     */
    public function testComparesADescriptionWithWhereTheClaimIs(): void
    {
        $this->assertTrue(
            $this->mapping(['name'], [['credentialSubject', 'name']], self::DATA_MODEL_SD_JWT)->isEffective(),
        );
        $this->assertFalse($this->mapping(['name'], [['name']], self::DATA_MODEL_SD_JWT)->isDeclared());
    }


    /**
     * So that the overview can say that it is the format which has no place for it, not the description.
     */
    public function testTellsAPathWithoutAPlaceFromOneWhichIsNotDescribed(): void
    {
        $mapping = $this->mapping(['name'], [['name']], self::JWT);

        $this->assertTrue($mapping->isDeclared());
        $this->assertFalse($mapping->isEffective());
    }


    #[DataProvider('targetsWhichAreNoPath')]
    public function testRefusesATargetWhichIsNoPath(mixed $target): void
    {
        $mapping = $this->mapping($target, [['name']]);

        $this->assertFalse($mapping->isWellFormed());
        $this->assertNull($mapping->getLocation());
        $this->assertFalse($mapping->isEffective());
        $this->assertStringContainsString(
            'The attribute "attribute" is mapped to what is not a path',
            (string)$this->sut()->findFault(self::SD_JWT_VC, [$mapping]),
        );
    }


    public static function targetsWhichAreNoPath(): Iterator
    {
        yield 'null' => [null];
        yield 'a string' => ['name'];
        yield 'an empty list' => [[]];
        yield 'a list with an index' => [['name', 0]];
        yield 'a list with null' => [['name', null]];
        yield 'an array with names' => [['path' => 'name']];
    }


    /**
     * @param list<string> $target
     */
    #[DataProvider('targetsWhichAreTaken')]
    public function testRefusesAPathWhichIsNotForAnAttribute(string $format, array $target, ?string $fault): void
    {
        // Not described, and refused all the same.
        $found = $this->sut()->findFault($format, [$this->mapping($target, format: $format)]);

        if ($fault === null) {
            $this->assertNull($found);
        } else {
            $this->assertStringContainsString($fault, (string)$found);
        }
    }


    public static function targetsWhichAreTaken(): Iterator
    {
        yield 'a free one' => [self::SD_JWT_VC, ['name'], null];
        yield 'a name of the encoding' => [self::SD_JWT_VC, ['name', '_sd'], 'reserved for the encoding'];
        yield 'the same in the data model' => [self::DATA_MODEL_SD_JWT, ['...'], 'reserved for the encoding'];
        yield 'the same in a format without the encoding' => [self::JWT, ['credentialSubject', '_sd'], null];
        yield 'a claim of the issuer' => [self::SD_JWT_VC, ['iss'], '["iss"], but ["iss"] is not for an attribute'];
        yield 'one inside such a claim' => [self::SD_JWT_VC, ['cnf', 'jwk'], 'but ["cnf"] is not for an attribute'];
        yield 'one around such a claim' => [
            self::DATA_MODEL_SD_JWT,
            ['credentialSubject'],
            '["credentialSubject"], but ["credentialSubject","id"] is not for an attribute',
        ];
        yield 'one by the shorthand' => [
            self::DATA_MODEL_SD_JWT,
            ['id'],
            '["credentialSubject","id"], but ["credentialSubject","id"] is not for an attribute',
        ];
        yield 'a claim only some credentials have' => [self::SD_JWT_VC, ['status'], 'is not for an attribute'];
        yield 'the subject' => [self::SD_JWT_VC, ['sub'], 'is not for an attribute'];
        yield 'one which can not be disclosed selectively' => [
            self::SD_JWT_VC,
            ['vct#integrity'],
            'is not for an attribute',
        ];
        yield 'the same in the subject of the data model' => [self::DATA_MODEL_SD_JWT, ['vct#integrity'], null];
        yield 'one which has no place' => [self::JWT, ['iss'], null];
    }


    /**
     * @param list<string> $first
     * @param list<string> $second
     */
    #[DataProvider('pairsOfTargets')]
    public function testRefusesTwoAttributesForOneClaim(array $first, array $second, ?string $fault): void
    {
        $sut = $this->sut();
        // The one path is described, whichever it is, but for "not_described".
        $mappings = $sut->read(
            self::SD_JWT_VC,
            [['name'], ['mail'], ['0'], ['1']],
            [['first' => $first], ['second' => $second]],
        );

        $found = $sut->findFault(self::SD_JWT_VC, $mappings);

        if ($fault === null) {
            $this->assertNull($found);
        } else {
            $this->assertStringContainsString('The attribute "second" is mapped to ' . $fault, (string)$found);
        }
    }


    public static function pairsOfTargets(): Iterator
    {
        yield 'two claims' => [['name'], ['mail'], null];
        yield 'two members of a claim' => [['name', 'a'], ['name', 'b'], null];
        yield 'the same' => [['name'], ['name'], '["name"], and another ("first") to ["name"]'];
        yield 'one inside' => [['name'], ['name', 'a'], '["name","a"], and another ("first") to ["name"]'];
        yield 'one around' => [['name', 'a'], ['name'], '["name"], and another ("first") to ["name","a"]'];
        yield 'two names which look like numbers' => [['0'], ['1'], null];
        yield 'the same, not described' => [['not_described'], ['not_described'], null];
    }


    /**
     * @param list<string> $target
     * @param list<mixed> $claimPath
     */
    #[DataProvider('claimsAMappingGives')]
    public function testTellsWhichClaimsAMappingCanGive(array $target, array $claimPath, bool $canGive): void
    {
        $mapping = $this->mapping($target, [['person'], ['roles']]);

        $this->assertSame($canGive, $this->sut()->canGive($mapping, $claimPath));
    }


    public static function claimsAMappingGives(): Iterator
    {
        yield 'the claim' => [['roles'], ['roles'], true];
        yield 'every element' => [['roles'], ['roles', null], true];
        yield 'one element' => [['roles'], ['roles', 1], true];
        yield 'one around it' => [['person', 'name'], ['person'], true];
        yield 'a member' => [['roles'], ['roles', 'first'], false];
        yield 'something in an element' => [['roles'], ['roles', null, null], false];
        yield 'another claim' => [['roles'], ['person'], false];
        yield 'no claim' => [['roles'], [], false];
        yield 'one which is not written' => [['not_described'], ['not_described'], false];
    }


    public function testCanNotGiveWhatHasNoPlace(): void
    {
        $this->assertFalse($this->sut()->canGive($this->mapping(['name'], [['name']], self::JWT), ['name']));
    }


    /**
     * @param array<list<mixed>> $claimPaths
     */
    #[DataProvider('valuesOfAnAttribute')]
    public function testMapsAnAttributeToAClaim(array $claimPaths, mixed $values, array $claims): void
    {
        $mapped = $this->sut()->map(
            [$this->mapping(['roles'], $claimPaths)],
            ['attribute' => $values, 'other' => ['x']],
        );

        $this->assertSame($claims, array_map(
            static fn(CredentialClaim $claim): array => [$claim->getLocation(), $claim->getValue()],
            $mapped->all(),
        ));
    }


    public static function valuesOfAnAttribute(): Iterator
    {
        $isDescribed = [['roles']];
        $areElementsDescribed = [['roles', null]];

        yield 'one value' => [$isDescribed, ['staff'], [[['roles'], 'staff']]];
        yield 'one value where elements are described' => [
            $areElementsDescribed,
            ['staff'],
            [[['roles'], ['staff']]],
        ];
        yield 'two values' => [$isDescribed, ['staff', 'member'], [[['roles'], ['staff', 'member']]]];
        yield 'a string' => [$isDescribed, 'staff', [[['roles'], 'staff']]];
        yield 'an empty string' => [$isDescribed, [''], [[['roles'], '']]];
        yield 'no value' => [$isDescribed, [], []];
        yield 'keys with a gap' => [$isDescribed, [1 => 'staff', 3 => 'member'], [[['roles'], ['staff', 'member']]]];
        yield 'one which is not described' => [[], ['staff'], []];
        // Not looked at, so not refused either.
        yield 'no strings where nothing is written' => [[], [1], []];
    }


    public function testLeavesOutAnAttributeTheUserDoesNotHave(): void
    {
        $this->assertSame([], $this->sut()->map([$this->mapping(['roles'], [['roles']])], [])->all());
    }


    #[DataProvider('valuesWhichAreNoStrings')]
    public function testRefusesAnAttributeWhichIsNotAListOfStrings(mixed $values): void
    {
        $this->expectException(OidcException::class);
        $this->expectExceptionMessage('The attribute "attribute" is not a list of strings');

        $this->sut()->map([$this->mapping(['roles'], [['roles']])], ['attribute' => $values]);
    }


    public static function valuesWhichAreNoStrings(): Iterator
    {
        yield 'null' => [null];
        yield 'a number' => [1];
        yield 'a list with a number' => [['staff', 1]];
        yield 'a list with null' => [[null]];
        yield 'a list of lists' => [[['staff']]];
        yield 'an array with names' => [['first' => 'staff']];
    }


    public function testDescribesAPathAsJson(): void
    {
        $this->assertSame('["a/b","č",null,0]', $this->sut()->describePath([2 => 'a/b', 5 => 'č', 6 => null, 7 => 0]));
        // One which can't be encoded is shown all the same.
        $this->assertSame("[\"\u{FFFD}\"]", $this->sut()->describePath(["\xFF"]));
    }
}
