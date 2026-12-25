<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials;

use Iterator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\VerifiableCredentials\IssuerWrittenClaims;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\IssuerClaimConditions;

/**
 * That these are the claims the issuer writes, JwtCredentialFormatIssuerTest and the tests of the Credential Endpoint
 * tell.
 */
#[CoversClass(IssuerWrittenClaims::class)]
#[CoversClass(IssuerClaimConditions::class)]
class IssuerWrittenClaimsTest extends TestCase
{
    /**
     * @param ?array<string,mixed> $confirmation
     */
    #[DataProvider('claimsOfFormats')]
    public function testGivesTheClaimsOfACredential(
        string $format,
        bool $isAll,
        ?array $confirmation,
        array $expected,
    ): void {
        $conditions = new IssuerClaimConditions(['One', 'Two'], 2, $isAll, $isAll, $isAll, $confirmation);

        $this->assertSame($expected, (new IssuerWrittenClaims())->in($format, $conditions)->toArray());
    }


    public static function claimsOfFormats(): Iterator
    {
        $jwt = ['iss' => '', 'iat' => 0, 'nbf' => 0, 'jti' => ''];
        $status = ['status' => ['status_list' => ['idx' => 0, 'uri' => '']]];
        $confirmation = ['jwk' => ['kty' => 'EC']];
        $dataModel = ['id' => '', 'type' => ['One', 'Two'], 'issuer' => '', 'credentialSubject' => ['id' => '']];
        $terms = ['termsOfUse' => ['type' => '', 'policyId' => '']];

        yield 'SD-JWT VC, bound to no key' => ['dc+sd-jwt', false, null, [...$jwt, 'vct' => '', 'sub' => '']];
        yield 'SD-JWT VC with everything' => [
            'dc+sd-jwt',
            true,
            $confirmation,
            [...$jwt, 'exp' => 0, 'cnf' => $confirmation, ...$status, 'vct' => '', 'fed' => ''],
        ];
        yield 'SD-JWT of the data model, bound to no key' => [
            'vc+sd-jwt',
            false,
            null,
            [...$jwt, 'sub' => '', ...$dataModel, '@context' => ['', ''], 'validFrom' => ''],
        ];
        yield 'SD-JWT of the data model with everything' => [
            'vc+sd-jwt',
            true,
            $confirmation,
            [
                ...$jwt,
                'exp' => 0,
                'cnf' => $confirmation,
                ...$status,
                'sub' => '',
                ...$dataModel,
                ...$terms,
                '@context' => ['', ''],
                'validFrom' => '',
                'validUntil' => '',
            ],
        ];
        yield 'JWT, bound to no key' => [
            'jwt_vc_json',
            false,
            null,
            [...$dataModel, '@context' => [''], 'issuanceDate' => ''],
        ];
        // What the JWT has beside the credential is not in it.
        yield 'JWT with everything' => [
            'jwt_vc_json',
            true,
            $confirmation,
            [...$dataModel, ...$terms, '@context' => [''], 'issuanceDate' => '', 'expirationDate' => ''],
        ];
        yield 'another format' => ['mso_mdoc', true, $confirmation, []];
    }


    /**
     * @param list<string> $expected The claims a credential has more under one condition.
     */
    #[DataProvider('claimsUnderOneCondition')]
    public function testGivesEachClaimUnderItsOwnCondition(
        string $format,
        bool $expires,
        bool $hasStatus,
        bool $isFederated,
        array $expected,
    ): void {
        $claimsWith = static fn(bool ...$conditions): array => (new IssuerWrittenClaims())
            ->in($format, new IssuerClaimConditions([], 1, ...[...$conditions, null]))->toArray();

        $this->assertEqualsCanonicalizing($expected, array_keys(array_diff_key(
            $claimsWith($expires, $hasStatus, $isFederated),
            $claimsWith(false, false, false),
        )));
    }


    public static function claimsUnderOneCondition(): Iterator
    {
        yield 'SD-JWT VC which expires' => ['dc+sd-jwt', true, false, false, ['exp']];
        yield 'SD-JWT VC with a status' => ['dc+sd-jwt', false, true, false, ['status']];
        yield 'SD-JWT VC of a federation entity' => ['dc+sd-jwt', false, false, true, ['fed']];
        yield 'SD-JWT of the data model which expires' => ['vc+sd-jwt', true, false, false, ['exp', 'validUntil']];
        yield 'SD-JWT of the data model with a status' => ['vc+sd-jwt', false, true, false, ['status']];
        yield 'SD-JWT of the data model of a federation entity' => ['vc+sd-jwt', false, false, true, ['termsOfUse']];
        yield 'JWT which expires' => ['jwt_vc_json', true, false, false, ['expirationDate']];
        // Beside the credential in the JWT.
        yield 'JWT with a status' => ['jwt_vc_json', false, true, false, []];
        yield 'JWT of a federation entity' => ['jwt_vc_json', false, false, true, ['termsOfUse']];
    }


    /**
     * @param list<list<string>> $expected
     */
    #[DataProvider('locationsOfFormats')]
    public function testGivesEveryPlaceTheIssuerMayWriteTo(string $format, array $expected): void
    {
        $this->assertEqualsCanonicalizing($expected, (new IssuerWrittenClaims())->locationsIn($format));
    }


    public static function locationsOfFormats(): Iterator
    {
        $jwt = [['iss'], ['iat'], ['nbf'], ['jti'], ['exp'], ['cnf'], ['status'], ['sub']];
        $dataModel = [
            ['id'], ['type'], ['issuer'], ['credentialSubject', 'id'], ['termsOfUse'], ['@context'],
        ];

        yield 'SD-JWT VC' => ['dc+sd-jwt', [...$jwt, ['vct'], ['fed']]];
        yield 'SD-JWT of the data model' => ['vc+sd-jwt', [...$jwt, ...$dataModel, ['validFrom'], ['validUntil']]];
        yield 'JWT' => ['jwt_vc_json', [...$dataModel, ['issuanceDate'], ['expirationDate']]];
        yield 'another format' => ['mso_mdoc', []];
    }


    #[DataProvider('pointersToIssuerWrittenClaims')]
    public function testTellsWhetherAPointerMayTouchWhatTheIssuerWrites(
        string $format,
        array $claimPath,
        bool $may,
    ): void {
        $this->assertSame($may, (new IssuerWrittenClaims())->mayTouch($format, $claimPath));
    }


    public static function pointersToIssuerWrittenClaims(): Iterator
    {
        yield 'one' => ['dc+sd-jwt', ['exp'], true];
        yield 'inside one' => ['dc+sd-jwt', ['cnf', 'jwk'], true];
        yield 'an element of one' => ['vc+sd-jwt', ['type', null], true];
        yield 'around one' => ['jwt_vc_json', ['credentialSubject'], true];
        yield 'beside one' => ['jwt_vc_json', ['credentialSubject', 'given_name'], false];
        yield 'none' => ['dc+sd-jwt', ['given_name'], false];
        yield 'one of another format' => ['dc+sd-jwt', ['issuer'], false];
        yield 'one of the same name further inside' => ['dc+sd-jwt', ['address', 'exp'], false];
    }
}
