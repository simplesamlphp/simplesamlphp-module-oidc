<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Codebooks;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\Codebooks\AuthCodeSealOutcomeEnum;

#[CoversClass(AuthCodeSealOutcomeEnum::class)]
class AuthCodeSealOutcomeEnumTest extends TestCase
{
    /**
     * Every outcome, and whether it says the seal took the code's claim.
     *
     * @return array<string,array{0: \SimpleSAML\Module\oidc\Codebooks\AuthCodeSealOutcomeEnum, 1: bool}>
     */
    public static function outcomeProvider(): array
    {
        return [
            'entry missing' => [AuthCodeSealOutcomeEnum::EntryMissing, false],
            'already consumed' => [AuthCodeSealOutcomeEnum::AlreadyConsumed, false],
            'claim lost' => [AuthCodeSealOutcomeEnum::ClaimLost, false],
            'claim failed' => [AuthCodeSealOutcomeEnum::ClaimFailed, false],
            'claimed, entry missing' => [AuthCodeSealOutcomeEnum::ClaimedEntryMissing, true],
            'claimed, found consumed' => [AuthCodeSealOutcomeEnum::ClaimedFoundConsumed, true],
            'claimed, unconfirmed' => [AuthCodeSealOutcomeEnum::ClaimedUnconfirmed, true],
            'sealed' => [AuthCodeSealOutcomeEnum::Sealed, true],
        ];
    }


    #[DataProvider('outcomeProvider')]
    public function testTellsWhetherTheClaimWasTaken(AuthCodeSealOutcomeEnum $outcome, bool $isClaimTaken): void
    {
        $this->assertSame($isClaimTaken, $outcome->isClaimTaken());
    }


    public function testTheProviderCoversEveryOutcome(): void
    {
        $this->assertSame(
            array_map(fn(AuthCodeSealOutcomeEnum $outcome): string => $outcome->name, AuthCodeSealOutcomeEnum::cases()),
            array_map(fn(array $case): string => $case[0]->name, array_values(self::outcomeProvider())),
        );
    }
}
