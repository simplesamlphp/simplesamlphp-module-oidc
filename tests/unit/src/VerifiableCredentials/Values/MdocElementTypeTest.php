<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials\Values;

use InvalidArgumentException;
use Iterator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\Codebooks\MdocScalarTypeEnum;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\MdocElementType;
use SimpleSAML\OpenID\Cbor\Values\ArrayValue;
use SimpleSAML\OpenID\Cbor\Values\BooleanValue;
use SimpleSAML\OpenID\Cbor\Values\ByteString;
use SimpleSAML\OpenID\Cbor\Values\CborValueInterface;
use SimpleSAML\OpenID\Cbor\Values\DateTimeValue;
use SimpleSAML\OpenID\Cbor\Values\FullDate;
use SimpleSAML\OpenID\Cbor\Values\IntegerValue;
use SimpleSAML\OpenID\Cbor\Values\MapEntry;
use SimpleSAML\OpenID\Cbor\Values\MapValue;
use SimpleSAML\OpenID\Cbor\Values\TextString;

#[CoversClass(MdocElementType::class)]
#[CoversClass(MdocScalarTypeEnum::class)]
class MdocElementTypeTest extends TestCase
{
    /**
     * A mapped attribute and a value in the configuration are held to the same text.
     */
    #[DataProvider('textsOfATypeProvider')]
    public function testReadsTheTextOfAType(string $type, string $text, CborValueInterface $value): void
    {
        $sut = MdocElementType::fromConfiguration($type);

        $this->assertEquals($value, $sut->fromAttributeValues([$text]));
        $this->assertEquals($value, $sut->fromConfiguredValue($text));
    }


    public static function textsOfATypeProvider(): Iterator
    {
        yield 'text' => ['tstr', 'Müller', new TextString('Müller')];
        yield 'empty text' => ['tstr', '', new TextString('')];
        yield 'an integer' => ['int', '42', new IntegerValue(42)];
        yield 'an integer with a plus' => ['int', '+42', new IntegerValue(42)];
        yield 'an integer with zeros in front' => ['int', '-007', new IntegerValue(-7)];
        yield 'zero' => ['int', '000', new IntegerValue(0)];
        yield 'zero with a sign' => ['int', '-0', new IntegerValue(0)];
        yield 'the highest integer' => ['int', '9223372036854775807', new IntegerValue(PHP_INT_MAX)];
        yield 'the lowest integer' => ['int', '-9223372036854775808', new IntegerValue(PHP_INT_MIN)];
        yield 'true' => ['bool', 'true', new BooleanValue(true)];
        yield 'false' => ['bool', 'false', new BooleanValue(false)];
        yield 'octets' => ['bstr', '-_8', new ByteString("\xfb\xff")];
        yield 'no octets' => ['bstr', '', new ByteString('')];
        yield 'a date' => ['full-date', '2024-02-29', new FullDate('2024-02-29')];
        yield 'a time in UTC' => ['tdate', '2026-12-26T12:00:00Z', new DateTimeValue('2026-12-26T12:00:00Z')];
        yield 'a time with an offset' => [
            'tdate',
            '2026-12-26T00:30:00+01:00',
            new DateTimeValue('2026-12-25T23:30:00Z'),
        ];
        yield 'the first moment there is' => [
            'tdate',
            '0000-01-01T00:01:00+00:01',
            new DateTimeValue('0000-01-01T00:00:00Z'),
        ];
        yield 'the last moment there is' => [
            'tdate',
            '9999-12-31T23:58:59-00:01',
            new DateTimeValue('9999-12-31T23:59:59Z'),
        ];
    }


    #[DataProvider('textsNotOfATypeProvider')]
    public function testRefusesATextWhichIsNotOfTheType(string $type, string $text): void
    {
        $sut = MdocElementType::fromConfiguration($type);

        $this->assertNull($sut->fromAttributeValues([$text]));

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('A value is not a "' . $type . '".');

        $sut->fromConfiguredValue($text);
    }


    public static function textsNotOfATypeProvider(): Iterator
    {
        yield 'text which is not UTF-8' => ['tstr', "\xff"];
        yield 'no integer' => ['int', ''];
        yield 'a sign alone' => ['int', '-'];
        yield 'a fraction' => ['int', '1.0'];
        yield 'an exponent' => ['int', '1e3'];
        yield 'an integer with a space' => ['int', ' 1'];
        yield 'an integer with a line end' => ['int', "1\n"];
        yield 'an integer too high' => ['int', '9223372036854775808'];
        yield 'an integer too low' => ['int', '-9223372036854775809'];
        yield 'another case' => ['bool', 'True'];
        yield 'a boolean as a digit' => ['bool', '1'];
        yield 'octets with padding' => ['bstr', '-_8='];
        yield 'octets in base64' => ['bstr', '+/8'];
        yield 'octets with bits left over' => ['bstr', '-_9'];
        yield 'octets with a space' => ['bstr', '-_ 8'];
        yield 'octets cut short' => ['bstr', 'A'];
        yield 'a day there is not' => ['full-date', '2026-02-29'];
        yield 'a date with a time' => ['full-date', '2026-12-26T12:00:00Z'];
        yield 'a time without an offset' => ['tdate', '2026-12-26T12:00:00'];
        yield 'a time with a fraction' => ['tdate', '2026-12-26T12:00:00.0Z'];
        yield 'a leap second' => ['tdate', '2016-12-31T23:59:60Z'];
        yield 'a time on a day there is not' => ['tdate', '2026-02-29T12:00:00Z'];
        yield 'an offset with too many hours' => ['tdate', '2026-12-26T12:00:00+24:00'];
        yield 'an offset with too many minutes' => ['tdate', '2026-12-26T12:00:00+00:60'];
        yield 'a time before the year 0' => ['tdate', '0000-01-01T00:00:00+00:01'];
        yield 'a time after the year 9999' => ['tdate', '9999-12-31T23:59:00-00:01'];
    }


    public function testTakesOneValueForASingleOne(): void
    {
        $sut = MdocElementType::text();

        $this->assertEquals(new TextString('a'), $sut->fromAttributeValues(['a']));
        $this->assertNull($sut->fromAttributeValues([]));
        $this->assertNull($sut->fromAttributeValues(['a', 'b']));
        $this->assertTrue($sut->isOfAttribute());
        $this->assertFalse($sut->isArray());
        $this->assertFalse($sut->isMap());
        $this->assertNull($sut->getItemType());
        $this->assertNull($sut->getMemberType('a'));
    }


    public function testMakesAnArrayOfAllTheValuesOrOfNone(): void
    {
        $sut = MdocElementType::fromConfiguration(['int']);

        $this->assertTrue($sut->isArray());
        $this->assertFalse($sut->isMap());
        $this->assertTrue($sut->isOfAttribute());
        $this->assertEquals(MdocElementType::fromConfiguration('int'), $sut->getItemType());

        $this->assertEquals(new ArrayValue(new IntegerValue(1)), $sut->fromAttributeValues(['1']));
        $this->assertEquals(
            new ArrayValue(new IntegerValue(2), new IntegerValue(1)),
            $sut->fromAttributeValues(['2', '1']),
        );
        $this->assertNull($sut->fromAttributeValues(['1', 'two', '3']));
        $this->assertNull($sut->fromAttributeValues([]));
    }


    public function testMakesNoMapOfAnAttribute(): void
    {
        $map = MdocElementType::fromConfiguration(['locality' => 'tstr', 'codes' => ['int']]);
        $maps = MdocElementType::fromConfiguration([['locality' => 'tstr']]);
        $arrays = MdocElementType::fromConfiguration([['tstr']]);

        $this->assertTrue($map->isMap());
        $this->assertFalse($map->isArray());
        $this->assertEquals(MdocElementType::text(), $map->getMemberType('locality'));
        $this->assertTrue($map->getMemberType('codes')?->isArray());
        $this->assertNull($map->getMemberType('country'));

        foreach ([$map, $maps, $arrays] as $type) {
            $this->assertFalse($type->isOfAttribute());
            $this->assertNull($type->fromAttributeValues(['a']));
        }
    }


    public function testReadsAConfiguredValue(): void
    {
        $sut = MdocElementType::fromConfiguration([
            ['code' => 'tstr', 'since' => 'full-date', 'level' => 'int', 'valid' => 'bool', 'signs' => ['tstr']],
        ]);

        $this->assertEquals(
            new ArrayValue(
                new MapValue(
                    new MapEntry('code', new TextString('B')),
                    new MapEntry('since', new FullDate('2026-12-26')),
                    new MapEntry('level', new IntegerValue(-1)),
                    new MapEntry('valid', new BooleanValue(false)),
                    new MapEntry('signs', new ArrayValue()),
                ),
                new MapValue(),
            ),
            $sut->fromConfiguredValue([
                ['code' => 'B', 'since' => '2026-12-26', 'level' => -1, 'valid' => false, 'signs' => []],
                [],
            ]),
        );
    }


    #[DataProvider('valuesNotOfATypeProvider')]
    public function testRefusesAConfiguredValueOfAnotherType(mixed $type, mixed $value, string $message): void
    {
        $sut = MdocElementType::fromConfiguration($type);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        $sut->fromConfiguredValue($value);
    }


    public static function valuesNotOfATypeProvider(): Iterator
    {
        yield 'an integer for text' => ['tstr', 1, 'not a "tstr"'];
        yield 'a boolean for an integer' => ['int', true, 'not a "int"'];
        yield 'an integer for a boolean' => ['bool', 1, 'not a "bool"'];
        yield 'null' => ['tstr', null, 'not a "tstr"'];
        yield 'a list for a single value' => ['tstr', ['a'], 'not a "tstr"'];
        yield 'a single value for an array' => [['tstr'], 'a', 'not an array'];
        yield 'names in an array' => [['tstr'], ['a' => 'b'], 'not a list'];
        yield 'an item of another type' => [['int'], [1, 'two'], 'not a "int"'];
        yield 'a single value for a map' => [['a' => 'tstr'], 'a', 'not an array'];
        yield 'a member of another type' => [['a' => 'int'], ['a' => 'b'], 'not a "int"'];
        yield 'a member it does not have' => [['a' => 'tstr'], ['b' => 'c'], 'a member its type does not have'];
        yield 'a list for a map' => [['a' => 'tstr'], ['b'], 'a member its type does not have'];
    }


    #[DataProvider('noTypesProvider')]
    public function testRefusesWhatIsNoType(mixed $type, string $message): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        MdocElementType::fromConfiguration($type);
    }


    public static function noTypesProvider(): Iterator
    {
        yield 'another name' => ['text', 'none of those there are (tstr, int, bool, bstr, full-date, tdate)'];
        yield 'an integer' => [1, 'neither the name of one'];
        yield 'null' => [null, 'neither the name of one'];
        yield 'an empty array' => [[], 'neither the name of one'];
        yield 'two types for the items' => [['tstr', 'int'], 'more than one type for its items'];
        yield 'no type for the items' => [['text'], 'none of those there are'];
        yield 'no type for a member' => [['a' => []], 'neither the name of one'];
        yield 'an integer for the name of a member' => [['a' => 'tstr', '0' => 'tstr'], 'is an integer, or is not'];
        yield 'a name which is not UTF-8' => [["\xff" => 'tstr'], 'is an integer, or is not UTF-8'];
    }


    #[DataProvider('restsOfAPathProvider')]
    public function testTellsWhetherAPathIsInItsShape(mixed $type, array $path, bool $isAdmitted): void
    {
        $this->assertSame($isAdmitted, MdocElementType::fromConfiguration($type)->admits($path));
    }


    public static function restsOfAPathProvider(): Iterator
    {
        $map = ['locality' => 'tstr', 'codes' => ['int']];

        yield 'all of text' => ['tstr', [], true];
        yield 'every item of text' => ['tstr', [null], false];
        yield 'an item of text' => ['tstr', [0], false];
        yield 'a member of text' => ['tstr', ['a'], false];
        yield 'every item' => [['tstr'], [null], true];
        yield 'an item' => [['tstr'], [3], true];
        yield 'a negative index' => [['tstr'], [-1], false];
        yield 'a member of an array' => [['tstr'], ['0'], false];
        yield 'something in an item of text' => [['tstr'], [0, 0], false];
        yield 'a member' => [$map, ['locality'], true];
        yield 'a member it does not have' => [$map, ['country'], true];
        yield 'something in a member it does not have' => [$map, ['country', null], true];
        yield 'an integer in a map' => [$map, [0], true];
        yield 'a negative integer in a map' => [$map, [-1], true];
        yield 'an item of a member which is text' => [$map, ['locality', 0], false];
        yield 'a member of a member which is an array' => [$map, ['codes', 'a'], false];
        yield 'a fraction in a map' => [$map, [1.0], false];
        yield 'every item of a map' => [$map, [null], false];
        yield 'an item in a member' => [$map, ['codes', 1], true];
        yield 'a member of each item' => [[$map], [null, 'locality'], true];
        yield 'a fraction' => [['tstr'], [1.0], false];
    }
}
