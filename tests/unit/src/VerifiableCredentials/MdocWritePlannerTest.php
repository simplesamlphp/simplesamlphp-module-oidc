<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials;

use InvalidArgumentException;
use Iterator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\Codebooks\MdocDerivedDateEnum;
use SimpleSAML\Module\oidc\Codebooks\MdocScalarTypeEnum;
use SimpleSAML\Module\oidc\VerifiableCredentials\AttributeClaimMapper;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocWritePlanner;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocElementType;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite;
use SimpleSAML\OpenID\Cbor\Values\TextString;

#[CoversClass(MdocWritePlanner::class)]
#[CoversClass(MdocWrite::class)]
#[CoversClass(MdocElementType::class)]
#[CoversClass(MdocScalarTypeEnum::class)]
#[CoversClass(AttributeClaimMapper::class)]
class MdocWritePlannerTest extends TestCase
{
    protected const string NS = 'org.example.1';

    protected const string PID = 'eu.europa.ec.eudi.pid.1';

    protected const array TYPES = [
        self::NS => [
            'nationality' => ['tstr'],
            'place' => ['locality' => 'tstr', 'codes' => ['int']],
            'categories' => [['code' => 'tstr']],
            'issued' => 'tdate',
            'expires' => 'full-date',
        ],
    ];


    /**
     * @return list<\SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite>
     */
    protected function plan(array $attributeMap, array $claimPaths = [], mixed $issuerDataElements = []): array
    {
        return (new MdocWritePlanner())->plan($attributeMap, $claimPaths, self::TYPES, $issuerDataElements);
    }


    public function testPlansWhatIsMappedAndWhatTheIssuerGives(): void
    {
        $writes = $this->plan(
            [['sn' => [self::NS, 'family_name']], ['l' => [self::NS, 'place', 'locality']]],
            [[self::NS, 'family_name']],
            [self::NS => ['authority' => 'Example', 'issued' => MdocDerivedDateEnum::ValidFrom]],
        );

        $this->assertEquals([
            new MdocWrite([self::NS, 'family_name'], MdocElementType::text(), 'sn', true),
            new MdocWrite([self::NS, 'place', 'locality'], MdocElementType::text(), 'l', false),
            new MdocWrite([self::NS, 'authority'], MdocElementType::text(), new TextString('Example'), true),
            new MdocWrite(
                [self::NS, 'issued'],
                MdocElementType::fromConfiguration('tdate'),
                MdocDerivedDateEnum::ValidFrom,
                true,
            ),
        ], $writes);
    }


    /**
     * As for the other formats, only the first attribute of an entry is mapped, which the configuration overview tells.
     */
    public function testTellsAnEntryWithFurtherAttributes(): void
    {
        $writes = $this->plan(
            [['sn' => [self::NS, 'family_name'], 'cn' => [self::NS, 'name']], ['mail' => [self::NS, 'mail']]],
            [],
            [self::NS => ['authority' => 'Example']],
        );

        $this->assertSame(
            ['sn' => true, 'mail' => false, 'authority' => false],
            array_combine(
                ['sn', 'mail', 'authority'],
                array_map(static fn(MdocWrite $write): bool => $write->hasOtherPairs(), $writes),
            ),
        );
    }


    #[DataProvider('coverageProvider')]
    public function testWritesAnAttributeWhereADescribedClaimCoversIt(
        array $path,
        array $claimPath,
        bool $isEffective,
    ): void {
        $writes = $this->plan([['a' => $path]], [[self::NS, 'another'], $claimPath]);

        $this->assertCount(1, $writes);
        $this->assertSame($isEffective, $writes[0]->isEffective());
    }


    public static function coverageProvider(): Iterator
    {
        $locality = [self::NS, 'place', 'locality'];
        $nationality = [self::NS, 'nationality'];

        yield 'the same' => [[self::NS, 'name'], [self::NS, 'name'], true];
        yield 'one around it' => [$locality, [self::NS, 'place'], true];
        yield 'another member' => [$locality, [self::NS, 'place', 'country'], false];
        yield 'another namespace' => [[self::NS, 'name'], ['org.example.2', 'name'], false];
        yield 'every item' => [$nationality, [...$nationality, null], true];
        yield 'one item' => [$nationality, [...$nationality, 0], false];
        yield 'every item of an item' => [$nationality, [...$nationality, null, null], false];
        yield 'every item of an array in a map' => [
            [self::NS, 'place', 'codes'],
            [self::NS, 'place', 'codes', null],
            true,
        ];
        yield 'every item of text' => [[self::NS, 'name'], [self::NS, 'name', null], false];
        yield 'an empty path' => [[self::NS, 'name'], [], false];
    }


    #[DataProvider('claimPathsProvider')]
    public function testTellsWhetherAClaimCanBeGiven(array $claimPath, bool $canBeGiven): void
    {
        $writes = (new MdocWritePlanner())->plan(
            [
                ['sn' => [self::NS, 'family_name']],
                ['c' => [self::NS, 'nationality']],
                ['l' => [self::NS, 'place', 'locality']],
                ['uid' => [self::NS, 'not_described']],
            ],
            [[self::NS, 'family_name'], [self::NS, 'nationality'], [self::NS, 'place']],
            self::TYPES,
            [self::NS => [
                'categories' => [['code' => 'A'], ['code' => 'B']],
                'issued' => MdocDerivedDateEnum::ValidFrom,
            ]],
        );

        $this->assertSame($canBeGiven, (new MdocWritePlanner())->canGive($writes, $claimPath));
    }


    public static function claimPathsProvider(): Iterator
    {
        yield 'a data element' => [[self::NS, 'family_name'], true];
        yield 'one which is not described' => [[self::NS, 'not_described'], false];
        yield 'one nothing writes' => [[self::NS, 'given_name'], false];
        yield 'an item of text' => [[self::NS, 'family_name', 0], false];
        yield 'an array' => [[self::NS, 'nationality'], true];
        yield 'every item' => [[self::NS, 'nationality', null], true];
        yield 'an item there may be' => [[self::NS, 'nationality', 7], true];
        yield 'a negative index' => [[self::NS, 'nationality', -1], false];
        yield 'a member of an array' => [[self::NS, 'nationality', '0'], false];
        yield 'something in an item' => [[self::NS, 'nationality', 0, 0], false];
        yield 'a map a member of which is written' => [[self::NS, 'place'], true];
        yield 'that member' => [[self::NS, 'place', 'locality'], true];
        yield 'another member' => [[self::NS, 'place', 'codes'], false];
        yield 'a configured value' => [[self::NS, 'categories'], true];
        yield 'something in it' => [[self::NS, 'categories', 1, 'code'], true];
        yield 'something in each of its items' => [[self::NS, 'categories', null, 'code'], true];
        yield 'an item it does not have' => [[self::NS, 'categories', 2], false];
        yield 'a member it does not have' => [[self::NS, 'categories', 0, 'sign'], false];
        yield 'a derived date' => [[self::NS, 'issued'], true];
        yield 'something in a derived date' => [[self::NS, 'issued', null], false];
        yield 'nothing' => [[], false];
    }


    #[DataProvider('unusableProvider')]
    public function testRefusesWhatCanNotBeUsed(
        mixed $attributeMap,
        mixed $elementTypes,
        mixed $issuerDataElements,
        string $message,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        (new MdocWritePlanner())->plan($attributeMap, [], $elementTypes, $issuerDataElements);
    }


    public static function unusableProvider(): Iterator
    {
        $name = [self::NS, 'name'];
        $noPath = 'is mapped to what is not a path into an mdoc';

        yield 'a mapping which is no list' => ['a', [], [], 'It is not a list of entries'];
        yield 'no path' => [[['a' => 'name']], [], [], $noPath];
        yield 'a namespace alone' => [[['a' => [self::NS]]], [], [], $noPath];
        yield 'an empty namespace' => [[['a' => ['', 'name']]], [], [], $noPath];
        yield 'an empty identifier' => [[['a' => [self::NS, '']]], [], [], $noPath];
        yield 'an index' => [[['a' => [self::NS, 'nationality', 0]]], self::TYPES, [], $noPath];
        yield 'every item' => [[['a' => [self::NS, 'nationality', null]]], self::TYPES, [], $noPath];
        yield 'a name which is not UTF-8' => [[['a' => [self::NS, 'place', "\xff"]]], self::TYPES, [], $noPath];
        yield 'a path which is no list' => [[['a' => [1 => self::NS, 0 => 'name']]], [], [], $noPath];
        yield 'a member of text' => [
            [['a' => [...$name, 'first']]],
            [],
            [],
            'to ["org.example.1","name","first"], which leads to a member the type of its data element does not have',
        ];
        yield 'a member the map does not have' => [
            [['a' => [self::NS, 'place', 'country']]],
            self::TYPES,
            [],
            'a member the type of its data element does not have',
        ];
        yield 'a map as a whole' => [[['a' => [self::NS, 'place']]], self::TYPES, [], 'whose type is a map'];
        yield 'an array of maps' => [[['a' => [self::NS, 'categories']]], self::TYPES, [], 'whose type is a map'];
        yield 'two attributes for a data element' => [
            [['a' => $name], ['b' => $name]],
            [],
            [],
            'Both ["org.example.1","name"] and ["org.example.1","name"] are written',
        ];
        yield 'an attribute and a configured value' => [
            [['a' => [self::NS, 'place', 'locality']]],
            self::TYPES,
            [self::NS => ['place' => ['codes' => [1]]]],
            'Both ["org.example.1","place","locality"] and ["org.example.1","place"] are written',
        ];
        yield 'types which are no array' => [[], 'tstr', [], 'The types of data elements are not arrays'];
        yield 'types without a namespace' => [[], [['name' => 'tstr']], [], 'The types of data elements are not'];
        yield 'types of an empty namespace' => [[], ['' => ['a' => 'tstr']], [], 'The types of data elements are not'];
        yield 'types without an identifier' => [[], [self::NS => ['tstr']], [], 'The types in a namespace are not'];
        yield 'no type' => [
            [],
            [self::NS => ['name' => 'text']],
            [],
            'The data element ["org.example.1","name"] is not usable: A type is none of those there are',
        ];
        yield 'values which are no array' => [[], [], 'a', 'The values of data elements are not arrays'];
        yield 'a value of another type' => [
            [],
            self::TYPES,
            [self::NS => ['expires' => 'tomorrow']],
            'The data element ["org.example.1","expires"] is not usable: A value is not a "full-date".',
        ];
        yield 'a derived date as text' => [
            [],
            self::TYPES,
            [self::NS => ['until' => MdocDerivedDateEnum::ValidUntil]],
            'its type has to be configured as "tdate" or "full-date"',
        ];
        yield 'a derived date as a list' => [
            [],
            [self::NS => ['until' => ['tdate']]],
            [self::NS => ['until' => MdocDerivedDateEnum::ValidUntil]],
            'its type has to be configured as "tdate" or "full-date"',
        ];

        foreach (['issuance_date', 'expiry_date'] as $date) {
            yield 'the ' . $date . ' of a PID derived' => [
                [],
                [self::PID => [$date => 'full-date']],
                [self::PID => [$date => MdocDerivedDateEnum::ValidFrom]],
                'is a date of the PID, not of the credential it is in',
            ];
        }
    }


    /**
     * Only deriving them is refused, and only in the namespace of the PID.
     */
    public function testTakesTheDatesOfAPidFromAnAttribute(): void
    {
        $types = ['issuance_date' => 'full-date'];
        $writes = (new MdocWritePlanner())->plan(
            [['issued' => [self::PID, 'issuance_date']]],
            [[self::PID, 'issuance_date']],
            [self::PID => $types, self::NS => $types],
            [self::NS => ['issuance_date' => MdocDerivedDateEnum::ValidFrom]],
        );

        $this->assertSame(['issued', MdocDerivedDateEnum::ValidFrom], [
            $writes[0]->getSource(),
            $writes[1]->getSource(),
        ]);
        $this->assertTrue($writes[0]->isEffective());
    }
}
