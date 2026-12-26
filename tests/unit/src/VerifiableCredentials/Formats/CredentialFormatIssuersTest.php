<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials\Formats;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use ReflectionClass;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\VerifiableCredentials\Formats\CredentialFormatIssuers;
use SimpleSAML\Module\oidc\VerifiableCredentials\Formats\JwtCredentialFormatIssuer;
use SimpleSAML\Module\oidc\VerifiableCredentials\Formats\MdocCredentialFormatIssuer;
use SimpleSAML\OpenID\Exceptions\OpenIdException;

#[CoversClass(CredentialFormatIssuers::class)]
class CredentialFormatIssuersTest extends TestCase
{
    protected JwtCredentialFormatIssuer $jwtCredentialFormatIssuer;

    protected MdocCredentialFormatIssuer $mdocCredentialFormatIssuer;


    protected function setUp(): void
    {
        // The formats they list are constant, so they need none of what they issue with.
        $this->jwtCredentialFormatIssuer =
        (new ReflectionClass(JwtCredentialFormatIssuer::class))->newInstanceWithoutConstructor();
        $this->mdocCredentialFormatIssuer =
        (new ReflectionClass(MdocCredentialFormatIssuer::class))->newInstanceWithoutConstructor();
    }


    protected function sut(): CredentialFormatIssuers
    {
        return new CredentialFormatIssuers($this->jwtCredentialFormatIssuer, $this->mdocCredentialFormatIssuer);
    }


    /**
     * Every format a credential configuration may have is issued by the issuer which says it issues it: one that
     * passed the configuration check and had no issuer would be advertised, and then fail at issuance.
     */
    public function testHasAnIssuerForEveryFormatAConfigurationMayHave(): void
    {
        $this->assertNotSame([], ModuleConfig::VCI_ISSUABLE_CREDENTIAL_FORMATS);

        foreach (ModuleConfig::VCI_ISSUABLE_CREDENTIAL_FORMATS as $format) {
            $issuer = $this->sut()->getFor($format);

            $this->assertContains($format, $issuer->getFormats());
        }

        $this->assertEqualsCanonicalizing(
            ModuleConfig::VCI_ISSUABLE_CREDENTIAL_FORMATS,
            [...$this->jwtCredentialFormatIssuer->getFormats(), ...$this->mdocCredentialFormatIssuer->getFormats()],
        );
    }


    #[DataProvider('otherFormatProvider')]
    public function testHasNoneForAnyOther(string $format): void
    {
        $this->expectException(OpenIdException::class);
        $this->expectExceptionMessage('Invalid credential format ID.');

        $this->sut()->getFor($format);
    }


    /**
     * @return array<string,array{string}>
     */
    public static function otherFormatProvider(): array
    {
        return [
            'ldp_vc' => ['ldp_vc'],
            'another case' => ['DC+SD-JWT'],
            'empty' => [''],
        ];
    }
}
