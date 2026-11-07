<?php

declare(strict_types=1);

/**
 * Derafu: XAdES - Library for XAdES electronic signatures.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsXades;

use Derafu\Certificate\Service\CertificateFaker;
use Derafu\Certificate\Service\CertificateLoader;
use Derafu\Xades\Contract\XadesSignerInterface;
use Derafu\Xades\Contract\XadesValidatorInterface;
use Derafu\Xades\Translation\XadesTranslationResourceProvider;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\YamlFileLoader;
use Symfony\Component\DependencyInjection\ServiceLocator;

/**
 * Loads the package's real configuration through a YAML consumer fixture.
 * Keep application services, translators, overrides and test locators in YAML;
 * only container bootstrapping belongs in this test's PHP infrastructure.
 */
#[CoversNothing]
final class ServicesTest extends TestCase
{
    private function loadContainer(): ContainerBuilder
    {
        $container = new ContainerBuilder();
        (new YamlFileLoader($container, new FileLocator(dirname(__DIR__) . '/fixtures/services')))
            ->load('services.yaml');

        return $container;
    }

    /** @return ServiceLocator<object> */
    private function services(ContainerBuilder $container): ServiceLocator
    {
        $container->compile();
        $services = $container->get('test.xades_services');
        self::assertInstanceOf(ServiceLocator::class, $services);

        return $services;
    }

    public function testEveryConfiguredServiceCanBeConstructed(): void
    {
        $services = $this->services($this->loadContainer());
        foreach (array_keys($services->getProvidedServices()) as $id) {
            self::assertTrue(class_exists($id) || interface_exists($id));
            self::assertInstanceOf($id, $services->get($id));
        }
    }

    public function testThePackageKeepsItsTranslationProviderPrivate(): void
    {
        $container = $this->loadContainer();
        self::assertFalse($container->getDefinition(XadesTranslationResourceProvider::class)->isPublic());
    }

    public function testTheTaggedProviderExposesThePackageCatalogue(): void
    {
        $container = $this->loadContainer();
        self::assertArrayHasKey(
            XadesTranslationResourceProvider::class,
            $container->findTaggedServiceIds('derafu_translation.resource_provider')
        );
        $provider = $this->services($container)->get(XadesTranslationResourceProvider::class);
        self::assertInstanceOf(XadesTranslationResourceProvider::class, $provider);
        $directories = [...$provider->getDirectories()];
        self::assertCount(1, $directories);
        self::assertSame(realpath(dirname(__DIR__, 2) . '/resources/translations'), realpath($directories[0]));
        self::assertFileExists($directories[0] . '/errors+intl-icu.es.php');
    }

    public function testTheServicesSignAndValidateWithXades(): void
    {
        $services = $this->services($this->loadContainer());
        $signer = $services->get(XadesSignerInterface::class);
        $validator = $services->get(XadesValidatorInterface::class);
        self::assertInstanceOf(XadesSignerInterface::class, $signer);
        self::assertInstanceOf(XadesValidatorInterface::class, $validator);
        $certificate = (new CertificateFaker(new CertificateLoader()))->createFake();

        $signed = $signer->sign('<Root><Doc Id="A"/></Root>', $certificate);

        self::assertTrue($validator->validate($signed)->isValid());
    }
}
