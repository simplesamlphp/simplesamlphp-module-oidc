<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials;

use DateTimeImmutable;
use Iterator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\Codebooks\MdocDerivedDateEnum;
use SimpleSAML\Module\oidc\Codebooks\MdocScalarTypeEnum;
use SimpleSAML\Module\oidc\VerifiableCredentials\AttributeClaimMapper;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocDatasetBuilder;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocWritePlanner;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\ClaimsSelection;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocDataset;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocElementType;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocWrite;
use SimpleSAML\OpenID\Cbor\Values\ArrayValue;
use SimpleSAML\OpenID\Cbor\Values\CborValueInterface;
use SimpleSAML\OpenID\Cbor\Values\DateTimeValue;
use SimpleSAML\OpenID\Cbor\Values\FullDate;
use SimpleSAML\OpenID\Cbor\Values\MapEntry;
use SimpleSAML\OpenID\Cbor\Values\MapValue;
use SimpleSAML\OpenID\Cbor\Values\TextString;

#[CoversClass(MdocDatasetBuilder::class)]
#[CoversClass(MdocDataset::class)]
#[CoversClass(MdocWritePlanner::class)]
#[CoversClass(MdocWrite::class)]
#[CoversClass(MdocElementType::class)]
#[CoversClass(MdocScalarTypeEnum::class)]
#[CoversClass(AttributeClaimMapper::class)]
#[CoversClass(ClaimsSelection::class)]
class MdocDatasetBuilderTest extends TestCase
{
    protected const string NS = 'org.example.1';

    protected const array ATTRIBUTES = [
        'sn' => ['Dent'],
        'c' => ['GB', 'BG'],
        'l' => 'Cottington',
        'zip' => ['12'],
    ];


    /**
     * @param array<string,\SimpleSAML\OpenID\Cbor\Values\CborValueInterface> $members
     */
    protected static function map(array $members): MapValue
    {
        return new MapValue(...array_map(
            static fn(string|int $name, CborValueInterface $value): MapEntry => new MapEntry((string)$name, $value),
            array_keys($members),
            $members,
        ));
    }


    protected function build(array $userAttributes): MdocDataset
    {
        $writes = (new MdocWritePlanner())->plan(
            [
                ['sn' => [self::NS, 'family_name']],
                ['c' => [self::NS, 'nationality']],
                ['l' => [self::NS, 'place', 'locality']],
                ['zip' => [self::NS, '0']],
                ['uid' => [self::NS, 'not_described']],
            ],
            [[self::NS, 'family_name'], [self::NS, 'nationality'], [self::NS, 'place'], [self::NS, '0']],
            [self::NS => [
                'nationality' => ['tstr'],
                'place' => ['locality' => 'tstr'],
                'issued' => 'full-date',
                'expires' => 'tdate',
                'categories' => [['code' => 'tstr', 'sign' => 'tstr']],
            ]],
            [self::NS => [
                'issued' => MdocDerivedDateEnum::ValidFrom,
                'expires' => MdocDerivedDateEnum::ValidUntil,
                'categories' => [['code' => 'A', 'sign' => 'x'], ['code' => 'B']],
            ]],
        );

        return (new MdocDatasetBuilder())->build(
            $writes,
            $userAttributes,
            new DateTimeImmutable('2026-12-26T00:30:00+01:00'),
            new DateTimeImmutable('2027-01-26T00:30:00+01:00'),
        );
    }


    /**
     * What the data elements of a dataset are, by their identifiers.
     *
     * @return list<int|string>
     */
    protected function identifiersIn(MdocDataset $dataset): array
    {
        $elements = $dataset->toMapValue()->get(self::NS);

        return $elements instanceof MapValue ?
        array_map(static fn(MapEntry $entry): int|string => $entry->getKey(), $elements->getEntries()) :
        [];
    }


    public function testWritesTheValuesOfTheUserAndThoseOfTheIssuer(): void
    {
        $dataset = $this->build(self::ATTRIBUTES);
        $text = static fn(string $text): TextString => new TextString($text);

        $this->assertFalse($dataset->isEmpty());
        $this->assertSame([], $dataset->getNotConverted());
        $this->assertSame(
            self::map([self::NS => self::map([
                'family_name' => $text('Dent'),
                'nationality' => new ArrayValue($text('GB'), $text('BG')),
                'place' => self::map(['locality' => $text('Cottington')]),
                '0' => $text('12'),
                'issued' => new FullDate('2026-12-25'),
                'expires' => new DateTimeValue('2027-01-25T23:30:00Z'),
                'categories' => new ArrayValue(
                    self::map(['code' => $text('A'), 'sign' => $text('x')]),
                    self::map(['code' => $text('B')]),
                ),
            ])])->toCbor(),
            $dataset->toMapValue()->toCbor(),
        );
    }


    #[DataProvider('attributesProvider')]
    public function testLeavesOutWhatTheUserHasNoUsableValueOf(
        string $attributeName,
        mixed $values,
        string $identifier,
        bool $isNotConverted,
    ): void {
        $attributes = array_filter(
            [...self::ATTRIBUTES, $attributeName => $values],
            static fn(mixed $values): bool => $values !== null,
        );
        $dataset = $this->build($attributes);
        $expected = array_values(array_diff($this->identifiersIn($this->build(self::ATTRIBUTES)), [$identifier]));

        $this->assertSame($expected, $this->identifiersIn($dataset));
        $this->assertSame(
            $isNotConverted ? [$attributeName] : [],
            array_map(static fn(MdocWrite $write): mixed => $write->getSource(), $dataset->getNotConverted()),
        );
        // The function does not lose them.
        $this->assertCount(
            count($dataset->getNotConverted()),
            $dataset->filter(static fn(): bool => false)->getNotConverted(),
        );
    }


    public static function attributesProvider(): Iterator
    {
        yield 'no attribute' => ['sn', null, 'family_name', false];
        yield 'no values' => ['c', [], 'nationality', false];
        yield 'two values for one' => ['sn', ['Dent', 'Prefect'], 'family_name', true];
        yield 'an integer' => ['sn', [42], 'family_name', true];
        yield 'an integer alone' => ['sn', 42, 'family_name', true];
        yield 'names for the values' => ['c', ['a' => 'GB'], 'nationality', true];
        yield 'something else among them' => ['c', ['GB', null], 'nationality', true];
        yield 'text which is not UTF-8' => ['c', ['GB', "\xff"], 'nationality', true];
        // Its one member is left out, and there is no empty map.
        yield 'the one member of a map' => ['l', ['a', 'b'], 'place', true];
    }


    public function testReadsTheValuesAFilterLeftGapsIn(): void
    {
        $dataset = $this->build(['c' => [1 => 'GB', 3 => 'BG']]);

        $this->assertEquals(
            new ArrayValue(new TextString('GB'), new TextString('BG')),
            $dataset->filter(
                static fn(MdocWrite $write): bool => $write->getSource() === 'c',
            )->toMapValue()->get(self::NS)?->get('nationality'),
        );
    }


    public function testIsEmptyWithNothingWritten(): void
    {
        $dataset = (new MdocDatasetBuilder())->build([], [], new DateTimeImmutable(), new DateTimeImmutable());

        $this->assertTrue($dataset->isEmpty());
        $this->assertSame([], $dataset->toMapValue()->getEntries());
        $this->assertTrue($this->build(self::ATTRIBUTES)->filter(static fn(): bool => false)->isEmpty());
    }


    /**
     * @param list<array<mixed>> $selectedPaths
     * @param list<array<mixed>> $mandatoryPaths
     * @param list<int|string> $identifiers
     */
    #[DataProvider('selectionProvider')]
    public function testKeepsWhatTheWalletSelectedWholeOrTheConfigurationNeeds(
        array $selectedPaths,
        array $mandatoryPaths,
        array $identifiers,
    ): void {
        $inNameSpace = static fn(array $path): array => [self::NS, ...$path];

        $this->assertSame($identifiers, $this->identifiersIn((new MdocDatasetBuilder())->select(
            $this->build(self::ATTRIBUTES),
            array_map($inNameSpace, $mandatoryPaths),
            new ClaimsSelection(array_map($inNameSpace, $selectedPaths), []),
        )));
    }


    public static function selectionProvider(): Iterator
    {
        yield 'nothing' => [[], [], []];
        yield 'a data element' => [[['family_name']], [], ['family_name']];
        yield 'one there is not' => [[['given_name']], [], []];
        yield 'the map around a member' => [[['place']], [], ['place']];
        yield 'the member' => [[['place', 'locality']], [], ['place']];
        yield 'another member' => [[['place', 'country']], [], []];
        yield 'every item' => [[['nationality', null]], [], ['nationality']];
        yield 'each item by its index' => [[['nationality', 0], ['nationality', 1]], [], ['nationality']];
        yield 'one of two items' => [[['nationality', 0]], [], []];
        yield 'an item twice' => [[['nationality', 0], ['nationality', 0]], [], []];
        yield 'the identifier "0", which is text' => [[['0']], [], ['0']];
        yield 'a value of the issuer' => [[['issued']], [], ['issued']];
        yield 'one key of each map in an array' => [[['categories', null, 'code']], [], []];
        yield 'every key of each map in an array' => [
            [['categories', null, 'code'], ['categories', 0, 'sign']],
            [],
            ['categories'],
        ];
        yield 'one map and every key of the other' => [
            [['categories', 1], ['categories', 0, 'code'], ['categories', 0, 'sign']],
            [],
            ['categories'],
        ];
        yield 'what is mandatory' => [[], [['family_name']], ['family_name']];
        yield 'what is mandatory in a map' => [[], [['place', 'locality']], ['place']];
        yield 'a mandatory map whose member is written by itself' => [[], [['place']], ['place']];
        yield 'a mandatory item' => [[], [['nationality', 1]], ['nationality']];
        yield 'a mandatory key deep inside' => [[], [['categories', 0, 'sign']], ['categories']];
        yield 'both' => [[['family_name']], [['nationality', 0]], ['family_name', 'nationality']];
    }


    public function testTakesTheClaimsAWalletMarkedMandatoryForSelected(): void
    {
        $dataset = (new MdocDatasetBuilder())->select(
            $this->build(self::ATTRIBUTES),
            [],
            new ClaimsSelection([], [[self::NS, 'family_name']]),
        );

        $this->assertSame(['family_name'], $this->identifiersIn($dataset));
    }


    /**
     * What a wallet leaves unselected in one map does not come with what it selected there.
     */
    public function testKeepsAMemberOfAMapByItself(): void
    {
        $locality = [self::NS, 'place', 'locality'];
        $country = [self::NS, 'place', 'country'];
        $writes = (new MdocWritePlanner())->plan(
            [['l' => $locality], ['c' => $country]],
            [$locality, $country],
            [self::NS => ['place' => ['locality' => 'tstr', 'country' => 'tstr']]],
            [],
        );
        $builder = new MdocDatasetBuilder();
        $dataset = $builder->build(
            $writes,
            ['l' => ['Cottington'], 'c' => ['GB']],
            new DateTimeImmutable(),
            new DateTimeImmutable(),
        );
        $kept = $builder->select($dataset, [$locality], new ClaimsSelection([[self::NS, 'another']], []));

        $this->assertSame([], $builder->findMissing($dataset, [$locality, $country]));
        $this->assertSame([$country], $builder->findMissing($kept, [$locality, $country]));
    }


    public function testLeavesNothingOutForAWalletWhichNamesNoClaims(): void
    {
        $dataset = $this->build(self::ATTRIBUTES);

        $this->assertSame($dataset, (new MdocDatasetBuilder())->select($dataset, [[self::NS, 'family_name']], null));
    }


    public function testFindsThePathsWhichSelectNothing(): void
    {
        $there = [[self::NS, 'nationality', 1], [self::NS, 'categories', null, 'sign'], [self::NS, '0']];
        $missing = [
            [self::NS, 'nationality', 2],
            [self::NS, 'family_name', null],
            [self::NS, 'given_name'],
            ['org.example.2', 'family_name'],
            [self::NS, 'not_described'],
            [],
        ];

        $this->assertSame(
            $missing,
            (new MdocDatasetBuilder())->findMissing(
                $this->build([...self::ATTRIBUTES, 'uid' => ['arthur']]),
                [...$there, ...$missing],
            ),
        );
    }
}
