<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials\Values;

use Iterator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\ClaimsSelection;

#[CoversClass(ClaimsSelection::class)]
class ClaimsSelectionTest extends TestCase
{
    public function testHasEveryPathAndTellsTheMandatoryOnes(): void
    {
        $selection = new ClaimsSelection([['a']], [['b'], ['c', null]]);

        $this->assertSame([['b'], ['c', null], ['a']], $selection->getPaths());
        $this->assertSame([['b'], ['c', null]], $selection->getMandatoryPaths());
    }


    #[DataProvider('comparedSelections')]
    public function testTellsWhetherTwoAskForTheSame(
        array $optional,
        array $mandatory,
        array $otherOptional,
        array $otherMandatory,
        bool $isSame,
    ): void {
        $selection = new ClaimsSelection($optional, $mandatory);
        $other = new ClaimsSelection($otherOptional, $otherMandatory);

        $this->assertSame($isSame, $selection->getFingerprint() === $other->getFingerprint());
    }


    public static function comparedSelections(): Iterator
    {
        yield 'in another order' => [[['a'], ['b', 0]], [['c'], ['d']], [['b', 0], ['a']], [['d'], ['c']], true];
        yield 'nothing' => [[], [], [], [], true];
        yield 'another claim' => [[['a']], [], [['b']], [], false];
        yield 'one more' => [[['a']], [], [['a'], ['b']], [], false];
        yield 'another mandatory claim' => [[['a']], [['b']], [['a']], [['c']], false];
        yield 'mandatory in one' => [[['a']], [], [], [['a']], false];
        yield 'a name like an index' => [[['a', 0]], [], [['a', '0']], [], false];
        yield 'every element and the first' => [[['a', null]], [], [['a', 0]], [], false];
    }


    #[DataProvider('heldPaths')]
    public function testTellsWhetherOneSelectsNoMoreThanTheOther(array $path, array $otherPath, bool $isWithin): void
    {
        $this->assertSame(
            $isWithin,
            (new ClaimsSelection([$path], []))->isWithin(new ClaimsSelection([['other'], $otherPath], [])),
        );
        $this->assertSame(
            $isWithin,
            (new ClaimsSelection([['other']], [$path]))->isWithin(new ClaimsSelection([['other']], [$otherPath])),
        );
    }


    public static function heldPaths(): Iterator
    {
        yield 'the same' => [['a', 'b'], ['a', 'b'], true];
        yield 'inside' => [['a', 'b'], ['a'], true];
        yield 'around' => [['a'], ['a', 'b'], false];
        yield 'beside' => [['a', 'c'], ['a', 'b'], false];
        yield 'one element of every one' => [['a', 0, 'c'], ['a', null, 'c'], true];
        yield 'inside one element of every one' => [['a', 3, 'c'], ['a', null], true];
        yield 'every element of every one' => [['a', null, 'c'], ['a', null, 'c'], true];
        yield 'the array of every element' => [['a'], ['a', null], false];
        yield 'every element for one' => [['a', null], ['a', 0], false];
        yield 'another element' => [['a', 1], ['a', 0], false];
        yield 'a member for every element' => [['a', 'b'], ['a', null], false];
        yield 'a name like the index' => [['a', '0'], ['a', 0], false];
        yield 'an index like the name' => [['a', 0], ['a', '0'], false];
        // The key of a map in an mdoc, which is no element of an array.
        yield 'a negative integer for every element' => [['a', -1], ['a', null], false];
        yield 'the same negative integer' => [['a', -1], ['a', -1], true];
    }


    public function testSelectsNoMoreOnlyWhenEveryPathIsHeld(): void
    {
        $other = new ClaimsSelection([['a']], [['b']]);

        $this->assertTrue((new ClaimsSelection([['b', 'x']], [['a', 'y']]))->isWithin($other));
        $this->assertFalse((new ClaimsSelection([['a'], ['c']], []))->isWithin($other));
        $this->assertFalse((new ClaimsSelection([['a']], [['c']]))->isWithin($other));
        $this->assertTrue((new ClaimsSelection([], []))->isWithin($other));
    }


    /**
     * Such descriptions contradict each other and are refused before, but the answer is not to depend on that.
     */
    public function testLooksUnderBothAnIndexAndEveryElement(): void
    {
        $other = new ClaimsSelection([['a', 0, 'b'], ['a', null, 'c']], []);

        $this->assertTrue((new ClaimsSelection([['a', 0, 'b'], ['a', 0, 'c'], ['a', 1, 'c']], []))->isWithin($other));
        $this->assertFalse((new ClaimsSelection([['a', 1, 'b']], []))->isWithin($other));
    }


    /**
     * Compared one by one, these take 400 million comparisons.
     */
    public function testLooksManyPathsUpInOnePass(): void
    {
        $paths = array_map(static fn(int $number): array => ['claim' . $number], range(1, 20_000));
        $selection = new ClaimsSelection($paths, []);
        $startedAt = hrtime(true);

        $this->assertTrue($selection->isWithin(new ClaimsSelection(array_reverse($paths), [])));
        $this->assertLessThan(5, (hrtime(true) - $startedAt) / 1e9);
    }
}
