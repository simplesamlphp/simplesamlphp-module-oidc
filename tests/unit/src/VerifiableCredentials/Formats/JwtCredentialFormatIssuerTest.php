<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials\Formats;

use DateInterval;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SimpleSAML\Module\oidc\Codebooks\VciIssuerIdentifierModeEnum;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\Repositories\VciIssuerIdentityRepository;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\Module\oidc\StatusList\CredentialStatusIssuer;
use SimpleSAML\Module\oidc\Utils\VciContextResolver;
use SimpleSAML\Module\oidc\VerifiableCredentials\AttributeClaimMapper;
use SimpleSAML\Module\oidc\VerifiableCredentials\ClaimsSelector;
use SimpleSAML\Module\oidc\VerifiableCredentials\CredentialClaimFinder;
use SimpleSAML\Module\oidc\VerifiableCredentials\Formats\JwtCredentialFormatIssuer;
use SimpleSAML\Module\oidc\VerifiableCredentials\IssuerWrittenClaims;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\CredentialIssuance;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\IssuedCredentials;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciIssuerIdentity;
use SimpleSAML\Module\oidc\VerifiableCredentials\VciCertificateChainResolver;
use SimpleSAML\Module\oidc\VerifiableCredentials\VciIssuerIdentityResolver;
use SimpleSAML\OpenID\VerifiableCredentials;

/**
 * What this does apart from the Credential Endpoint. What it puts in a credential and signs, and what a wallet is
 * answered when it refuses, is tested through the endpoint (CredentialIssuerCredentialControllerTest).
 */
#[CoversClass(JwtCredentialFormatIssuer::class)]
#[AllowMockObjectsWithoutExpectations]
class JwtCredentialFormatIssuerTest extends TestCase
{
    protected MockObject $loggerServiceMock;

    protected MockObject $vciIssuerIdentityResolverMock;

    protected MockObject $vciIssuerIdentityRepositoryMock;

    protected MockObject $credentialStatusIssuerMock;


    protected function setUp(): void
    {
        $this->loggerServiceMock = $this->createMock(LoggerService::class);
        $this->vciIssuerIdentityResolverMock = $this->createMock(VciIssuerIdentityResolver::class);
        $this->vciIssuerIdentityRepositoryMock = $this->createMock(VciIssuerIdentityRepository::class);
        $this->credentialStatusIssuerMock = $this->createMock(CredentialStatusIssuer::class);
    }


    protected function sut(): JwtCredentialFormatIssuer
    {
        $moduleConfigMock = $this->createMock(ModuleConfig::class);
        $moduleConfigMock->method('getVciTimeClaimGranularity')->willReturn(new DateInterval('PT1H'));

        return new JwtCredentialFormatIssuer(
            $moduleConfigMock,
            $this->createMock(VerifiableCredentials::class),
            $this->loggerServiceMock,
            $this->vciIssuerIdentityResolverMock,
            $this->vciIssuerIdentityRepositoryMock,
            $this->createMock(VciContextResolver::class),
            $this->credentialStatusIssuerMock,
            new Helpers(),
            new AttributeClaimMapper(),
            new IssuerWrittenClaims(),
            new CredentialClaimFinder(),
            new ClaimsSelector(),
            $this->createMock(VciCertificateChainResolver::class),
        );
    }


    protected function issuerIdentity(): VciIssuerIdentity
    {
        return new VciIssuerIdentity(VciIssuerIdentifierModeEnum::Https, 'https://issuer.example.org', 'key-id');
    }


    #[DataProvider('unusableConfigurationProvider')]
    public function testRefusesAnSdJwtVcConfigurationWithoutAType(array $configuration): void
    {
        $this->loggerServiceMock->expects($this->once())->method('error')->with(
            $this->stringContains('Credential type (vct) missing'),
            ['credentialConfigurationId' => 'test_id'],
        );

        $this->expectException(OidcServerException::class);

        $this->sut()->assertUsable('test_id', $configuration);
    }


    /**
     * @return array<string,array{array<string,mixed>}>
     */
    public static function unusableConfigurationProvider(): array
    {
        return [
            'none' => [['format' => 'dc+sd-jwt']],
            'empty' => [['format' => 'dc+sd-jwt', 'vct' => '']],
            'not a string' => [['format' => 'dc+sd-jwt', 'vct' => ['urn:example:type']]],
        ];
    }


    #[DataProvider('usableConfigurationProvider')]
    public function testTakesAnyOtherConfiguration(array $configuration, int $warnings): void
    {
        $this->loggerServiceMock->expects($this->never())->method('error');
        $this->loggerServiceMock->expects($this->exactly($warnings))->method('warning')
            ->with($this->stringContains('not a URI'));

        $this->sut()->assertUsable('test_id', $configuration);
    }


    /**
     * @return array<string,array{array<string,mixed>,int}>
     */
    public static function usableConfigurationProvider(): array
    {
        return [
            'SD-JWT VC of a URI type' => [['format' => 'dc+sd-jwt', 'vct' => 'urn:example:type'], 0],
            'SD-JWT VC of a type which may collide' => [['format' => 'dc+sd-jwt', 'vct' => 'Diploma'], 1],
            'the data model as an SD-JWT, which has no vct' => [['format' => 'vc+sd-jwt'], 0],
            'the data model as a JWT, which has no vct' => [['format' => 'jwt_vc_json'], 0],
        ];
    }


    /**
     * With no proof there is no credential to build: no Status List entry is allocated, no issuer identity resolved.
     */
    #[DataProvider('formatProvider')]
    public function testIssuesNothingForNoProof(string $format): void
    {
        $this->credentialStatusIssuerMock->expects($this->never())->method('issueFor');
        $this->vciIssuerIdentityResolverMock->expects($this->never())->method('resolve');

        $issued = $this->sut()->issue(new CredentialIssuance(
            'test_id',
            ['format' => $format, 'vct' => 'urn:example:type'],
            $format,
            'user_id',
            ['givenName' => ['John']],
            [],
        ));

        $this->assertSame([], $issued->getCredentials());
        $this->assertSame([], $issued->getStatusBackedCredentialIds());
        $this->assertNull($issued->getIssuerIdentity());
    }


    /**
     * @return array<string,array{string}>
     */
    public static function formatProvider(): array
    {
        return [
            'jwt_vc_json' => ['jwt_vc_json'],
            'dc+sd-jwt' => ['dc+sd-jwt'],
            'vc+sd-jwt' => ['vc+sd-jwt'],
        ];
    }


    public function testRecordsTheIdentityTheCredentialsWereSignedUnder(): void
    {
        $issuerIdentity = $this->issuerIdentity();
        $this->vciIssuerIdentityRepositoryMock->expects($this->once())->method('recordUsage')
            ->with($this->identicalTo($issuerIdentity));

        $this->sut()->afterIssuance(new IssuedCredentials(['one', 'two'], [], $issuerIdentity));
    }


    public function testRecordsNothingWithoutAnIdentity(): void
    {
        $this->vciIssuerIdentityRepositoryMock->expects($this->never())->method('recordUsage');

        $this->sut()->afterIssuance(new IssuedCredentials([]));
    }


    /**
     * The credentials are about to be handed out, so a failure here is logged and no more.
     */
    public function testAFailureToRecordTheIdentityIsOnlyLogged(): void
    {
        $this->vciIssuerIdentityRepositoryMock->method('recordUsage')
            ->willThrowException(new RuntimeException('Could not write to the database.'));
        $this->loggerServiceMock->expects($this->once())->method('error')->with(
            'Could not record the issuer identity credentials were issued under.',
            ['issuer' => 'https://issuer.example.org', 'error' => 'Could not write to the database.'],
        );

        $this->sut()->afterIssuance(new IssuedCredentials(['one'], [], $this->issuerIdentity()));
    }
}
