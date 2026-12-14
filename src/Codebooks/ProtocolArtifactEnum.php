<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Codebooks;

/**
 * Protocol artifacts which can be kept in the protocol cache only, without a database row.
 *
 * @see \SimpleSAML\Module\oidc\ModuleConfig::OPTION_PROTOCOL_CACHE_ONLY_ARTIFACTS
 */
enum ProtocolArtifactEnum: string
{
    case AuthorizationCode = 'authorization_code';
    case AccessToken = 'access_token';
    case PushedAuthorizationRequest = 'pushed_authorization_request';
    case IssuerState = 'issuer_state';
}
