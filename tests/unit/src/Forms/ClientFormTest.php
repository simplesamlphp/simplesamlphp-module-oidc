<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Forms;

use DateTimeImmutable;
use Laminas\Diactoros\ServerRequest;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestDox;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\Bridges\SspBridge;
use SimpleSAML\Module\oidc\Codebooks\RegistrationTypeEnum;
use SimpleSAML\Module\oidc\Forms\ClientForm;
use SimpleSAML\Module\oidc\Forms\Controls\CsrfProtection;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;

#[CoversClass(ClientForm::class)]
#[UsesClass(Helpers::class)]
class ClientFormTest extends TestCase
{
    protected MockObject $csrfProtectionMock;

    protected MockObject $moduleConfigMock;

    protected MockObject $serverRequestMock;
    protected MockObject $sspBridgeMock;
    protected MockObject $sspBridgeAuthMock;
    protected MockObject $sspBridgeAuthSourceMock;
    protected Helpers $helpers;

    protected array $clientDataSample;

    /**
     * @throws \Exception
     */
    public function setUp(): void
    {
        parent::setUp();
        // Nette's own setParent() stays, so that addComponent() gives the control its name: since nette/forms
        // 3.3.2 every control of a form must have one, and getName() is final, so a mock can not stub it.
        $this->csrfProtectionMock = $this->getMockBuilder(CsrfProtection::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['getToken'])
            ->getMock();
        $this->moduleConfigMock = $this->createMock(ModuleConfig::class);
        $this->serverRequestMock = $this->createMock(ServerRequest::class);
        $this->sspBridgeMock = $this->createMock(SspBridge::class);
        $this->helpers = new Helpers();

        $this->sspBridgeAuthMock = $this->createMock(SspBridge\Auth::class);
        $this->sspBridgeMock->method('auth')->willReturn($this->sspBridgeAuthMock);

        $this->sspBridgeAuthSourceMock = $this->createMock(SspBridge\Auth\Source::class);
        $this->sspBridgeAuthMock->method('source')->willReturn($this->sspBridgeAuthSourceMock);

        $this->clientDataSample = [
            'id' => 'clientId',
            'secret' => 'clientSecret',
            'name' => 'Test',
            'description' => 'Test',
            'auth_source' => 'default-sp',
            'redirect_uri' => [0 => 'https://example.com/redirect',],
            'scopes' => [0 => 'openid', 1 => 'offline_access', 2 => 'profile',],
            'is_enabled' => false,
            'is_confidential' => true,
            'owner' => null,
            'post_logout_redirect_uri' => [0 => 'https://example.com/',],
            'backchannel_logout_uri' => 'https://example.com/logout',
            'entity_identifier' => 'https://example.com/',
            'client_registration_types' => [0 => 'automatic',],
            'federation_jwks' => ['keys' => [0 => [],],],
            'jwks' => ['keys' => [0 => [],],],
            'jwks_uri' => 'https://example.com/jwks',
            'signed_jwks_uri' => 'https://example.com/signed-jwks',
            'registration_type' => RegistrationTypeEnum::Manual,
            'updated_at' => DateTimeImmutable::__set_state(
                ['date' => '2025-02-05 15:05:27.000000', 'timezone_type' => 3, 'timezone' => 'UTC',],
            ),
            'created_at' => DateTimeImmutable::__set_state(
                ['date' => '2024-12-01 11:54:12.000000', 'timezone_type' => 3, 'timezone' => 'UTC',],
            ),
            'expires_at' => null,
            'is_federated' => false,
            'allowed_origin' => [],
        ];
    }

    protected function sut(
        ?ModuleConfig $moduleConfig = null,
        ?CsrfProtection $csrfProtection = null,
        ?SspBridge $sspBridge = null,
        ?Helpers $helpers = null,
    ): ClientForm {
        $moduleConfig ??= $this->moduleConfigMock;
        $csrfProtection ??= $this->csrfProtectionMock;
        $sspBridge ??= $this->sspBridgeMock;
        $helpers ??= $this->helpers;

        return new ClientForm(
            $moduleConfig,
            $csrfProtection,
            $sspBridge,
            $helpers,
        );
    }

    public static function validateOriginProvider(): array
    {
        return [
            ['example.com', false],
            ['https://example.com.', true],
            ['http://example.com.', true],
            ['http://foo.', true],
            ['http://foo', true],
            ['https://user:pass@example.com', false],
            ['http://example.com', true],
            ['https://example.com:2020', true],
            ['https://localhost:2020', true],
            ['http://localhost:2020', true],
            ['http://localhost', true],
            ['https://example.com/path', false],
            ['https://example.com:8080/path', false],
            ['http://*.example.com', false],
            ['http://*.example.com.', false],
            ['https://foo.example.com:80', true],
            ['http://*.example', false],
            ['http://foo.*.test.com', false],
            ['http://*', false],
            ['http://*.com', false],
            ['https://test........', false],
            ['https://developer.mozilla.org:80', true],
            ['http://attacker.bar/test.php', false],
            ['https://cors-test.codehappy.dev', true],
            ['http://80.345.28.123', true],
            ['https://127.0.0.1:8080', true],
            ['https://127.0.0.1:8080/path', false],
            ['https://user:pass@127.0.0.1:8080/path', false],
        ];
    }

    /**
     * @param   string  $url
     * @param   bool    $isValid
     *
     * @return void
     * @throws \Exception
     */
    #[DataProvider('validateOriginProvider')]
    #[TestDox('Allowed Origin URL: $url is expected to be $isValid')]
    public function testValidateOrigin(string $url, bool $isValid): void
    {
        $clientForm = $this->sut();
        $clientForm->setValues(['allowed_origin' => $url]);
        $clientForm->validateAllowedOrigin($clientForm);

        $this->assertEquals(!$isValid, $clientForm->hasErrors(), $url);
    }

    public function testSetDefaultsLeavesValidAuthSourceValue(): void
    {
        $this->sspBridgeAuthSourceMock->method('getSources')->willReturn(['default-sp']);

        $sut = $this->sut()->setDefaults($this->clientDataSample);

        $this->assertSame('default-sp', $sut->getValues()['auth_source']);
    }

    public function testSetDefaultsUnsetsAuthSourceIfNotValid(): void
    {
        $sut = $this->sut()->setDefaults($this->clientDataSample);

        $this->assertNull($sut->getValues()['auth_source']);
    }

    public static function redirectUriProvider(): array
    {
        return [
            ['https', false],
            ['https:', false],
            ['example', false],
            ['example.com', false],
            ['example.com/?foo=bar', false],
            ['www.example.com/?foo=bar', false],
            ['https://example', true],
            ['https://example.com', true],
            ['https://example.com/', true],
            ['https://example.com/foo', true],
            ['https://example.com/foo?bar=1', true],

            // To support OID4VCI
            ['openid-credential-offer://', true],
            ['foo://', true],
            ['https://', true],

            // Private-use URI schemes for native apps (RFC8252), with empty authority component
            ['app.immich:///oauth-callback', true],
            ['com.example.app:/oauth2redirect/example-provider', true],
            ['com.example.app:oauth2redirect', true],
            ['urn:ietf:wg:oauth:2.0:oob', true],
            ['x://a', true],

            // Scheme must comply with RFC3986, and no whitespace is allowed
            ['1foo://example.com', false],
            ['foo bar://example.com', false],
            ['  https://example.com', false],
            ['https://example.com/foo bar', false],
            ['://example.com', false],

            // Fragment component is not allowed (OIDC Core, 3.1.2.1)
            ['https://example.com/foo#bar', false],
            ['com.example.app:#oauth2redirect', false],
            ['app.immich:///oauth-callback#foo', false],
        ];
    }

    #[DataProvider('redirectUriProvider')]
    public function testCanValidateRedirectUri(string $url, bool $isValid): void
    {
        $sut = $this->sut();
        $sut->setValues(['redirect_uri' => $url]);
        $sut->validateRedirectUri($sut);

        $this->assertEquals(!$isValid, $sut->hasErrors(), $url);
    }
}
