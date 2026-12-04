<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Exceptions;

/**
 * Raised by ClientRepository::update() for a client which is no longer registered: its row is gone, or belongs to a
 * client registered since under its ID.
 *
 * An OidcException, which the admin UI shows for a client it could not find.
 */
class ClientNotFoundException extends OidcException
{
}
