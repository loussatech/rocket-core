<?php

namespace Rocket\Core\Tests\Support;

use Rocket\Core\Security\ApplicationEndpointsInterface;

/** The test application lets application tokens read its version, nothing else. */
final class ApplicationEndpoints implements ApplicationEndpointsInterface
{
    public function applicationEndpoints(): iterable
    {
        yield ['GET', '#^/api/system/version$#'];
    }
}
