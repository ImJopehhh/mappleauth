package net.mappleproject.mappleauth.bootstrap;

import org.junit.jupiter.api.Test;

import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

class OptionalProtocolLibIsolationTest {

    @Test
    void corePluginClassesLoadAndLinkWithoutProtocolLibOnClasspath() throws Exception {
        Path classesDir = Paths.get("target/classes").toAbsolutePath();
        URL[] urls = {classesDir.toUri().toURL()};

        try (URLClassLoader isolatedLoader = new URLClassLoader(urls, getClass().getClassLoader()) {
            @Override
            protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
                if (name.startsWith("com.comphenix.protocol.")) {
                    throw new ClassNotFoundException("Simulated missing ProtocolLib: " + name);
                }
                if (name.startsWith("net.mappleproject.mappleauth.")) {
                    synchronized (getClassLoadingLock(name)) {
                        Class<?> loaded = findLoadedClass(name);
                        if (loaded == null) {
                            try {
                                loaded = findClass(name);
                            } catch (ClassNotFoundException ignored) {
                                return super.loadClass(name, resolve);
                            }
                        }
                        if (resolve) {
                            resolveClass(loaded);
                        }
                        return loaded;
                    }
                }
                return super.loadClass(name, resolve);
            }
        }) {
            assertDoesNotThrow(() -> {
                Class<?> mainClass = Class.forName("net.mappleproject.mappleauth.MappleAuth", false, isolatedLoader);
                mainClass.getDeclaredFields();
                mainClass.getDeclaredMethods();

                Class<?> joinListener = Class.forName("net.mappleproject.mappleauth.listener.PlayerJoinListener", false, isolatedLoader);
                joinListener.getDeclaredFields();
                joinListener.getDeclaredMethods();
            }, "MappleAuth and PlayerJoinListener must load and link without ProtocolLib");
        }
    }
}
