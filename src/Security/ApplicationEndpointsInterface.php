<?php

namespace Rocket\Core\Security;

use Symfony\Component\DependencyInjection\Attribute\AutoconfigureTag;

/**
 * Endpoints an application token that does not impersonate anyone may call, besides GET /api/me:
 * the brick declares them (e.g. a browser extension that reads a list and runs a calculation).
 * The operations' own security must still let ROLE_APPLICATION in.
 */
#[AutoconfigureTag('rocket.application_endpoints')]
interface ApplicationEndpointsInterface
{
    /** @return iterable<array{0: string, 1: string}> [HTTP method, regular expression on the path] */
    public function applicationEndpoints(): iterable;
}
