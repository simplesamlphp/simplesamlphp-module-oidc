<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Utils;

use Iterator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\Entities\ClaimSetEntity;
use SimpleSAML\Module\oidc\Entities\Interfaces\ClientEntityInterface;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Utils\ClaimTranslatorExtractor;
use SimpleSAML\Module\oidc\Utils\RequestedClaimsFilter;

#[CoversClass(RequestedClaimsFilter::class)]
class RequestedClaimsFilterTest extends TestCase
{
    /** The claims of each scope: `shared` is in two, and the credential configuration `pid` has one named `acr`. */
    protected const array CLAIM_SETS = [
        'openid' => ['sub'],
        'profile' => ['name', 'shared'],
        'pid' => ['pid_claim', 'shared', 'acr'],
        'email' => ['email'],
    ];


    protected function sut(bool $isVciEnabled = true): RequestedClaimsFilter
    {
        $claimTranslatorExtractor = $this->createStub(ClaimTranslatorExtractor::class);
        $claimTranslatorExtractor->method('getClaimSet')->willReturnCallback(
            static fn(string $scope): ?ClaimSetEntity => isset(self::CLAIM_SETS[$scope]) ?
                new ClaimSetEntity($scope, self::CLAIM_SETS[$scope]) :
                null,
        );
        $moduleConfig = $this->createStub(ModuleConfig::class);
        $moduleConfig->method('getVciEnabled')->willReturn($isVciEnabled);
        $moduleConfig->method('getVciCredentialConfigurationIdsSupported')->willReturn(['pid', 'diploma']);

        return new RequestedClaimsFilter($claimTranslatorExtractor, $moduleConfig);
    }


    /**
     * @param string[] $scopes
     */
    protected function client(array $scopes = ['openid', 'profile', 'pid', 'diploma']): ClientEntityInterface
    {
        $client = $this->createStub(ClientEntityInterface::class);
        $client->method('getScopes')->willReturn($scopes);

        return $client;
    }


    /**
     * @param string[] $scopes
     * @param string[] $forRequest
     * @param string[]|null $forGrant
     */
    #[DataProvider('scopesOfARequest')]
    public function testLeavesTheClaimsTheClientMayHave(
        array $scopes,
        bool $isVciEnabled,
        array $forRequest,
        ?array $forGrant,
    ): void {
        $asked = array_fill_keys(
            ['name', 'shared', 'pid_claim', 'acr', 'auth_time', 'email', 'unknown', 42],
            ['essential' => true],
        );
        $claims = ['userinfo' => $asked, 'id_token' => $asked, 'other' => ['kept']];
        $left = static fn(array $names): array => [
            'userinfo' => array_fill_keys($names, ['essential' => true]),
            'id_token' => array_fill_keys($names, ['essential' => true]),
            'other' => ['kept'],
        ];
        $sut = $this->sut($isVciEnabled);

        $this->assertSame($left($forRequest), $sut->forRequest($claims, $this->client(), $scopes));
        $this->assertSame(
            $forGrant === null ? null : $left($forGrant),
            $sut->forGrant($claims, $this->client(), $scopes),
        );
    }


    public static function scopesOfARequest(): Iterator
    {
        $all = ['name', 'shared', 'pid_claim', 'acr', 'auth_time'];

        yield 'the credential configuration too' => [['openid', 'pid'], true, $all, $all];
        // An ordinary scope need not be asked for (OpenID Connect Core 1.0 section 5.5.1).
        yield 'not the credential configuration' => [
            ['openid'],
            true,
            ['name', 'shared', 'acr', 'auth_time'],
            ['name', 'shared', 'auth_time'],
        ];
        yield 'no openid' => [['pid'], true, $all, null];
        // The configurations are not in use then, and their names are free for scopes.
        yield 'issuance is off' => [['openid'], false, $all, $all];
    }


    /**
     * It gets no more of the credential configuration than a client which is registered with it.
     */
    public function testWithholdsTheClaimsOfACredentialConfigurationTheClientIsNotRegisteredWith(): void
    {
        $claims = ['userinfo' => ['name' => null, 'pid_claim' => null, 'acr' => null, 'auth_time' => null]];
        $client = $this->client(['openid', 'profile']);

        $this->assertSame(
            ['userinfo' => ['name' => null, 'acr' => null, 'auth_time' => null]],
            $this->sut()->forRequest($claims, $client, ['openid']),
        );
        $this->assertSame(
            ['userinfo' => ['name' => null, 'auth_time' => null]],
            $this->sut()->forGrant($claims, $client, ['openid']),
        );
    }


    public function testDropsAMemberWhichHoldsNoClaims(): void
    {
        $claims = ['userinfo' => 'name', 'id_token' => null, 'other' => 1];

        $this->assertSame(['other' => 1], $this->sut()->forRequest($claims, $this->client(), ['openid']));
        $this->assertSame(['other' => 1], $this->sut()->forGrant($claims, $this->client(), ['openid']));
        $this->assertSame([], $this->sut()->forRequest([], $this->client(), ['openid']));
    }
}
