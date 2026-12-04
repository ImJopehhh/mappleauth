package net.mappleproject.mappleauth.database;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.DriverPropertyInfo;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Properties;
import java.util.logging.Logger;

/**
 * Ensures the SQLite JDBC driver is available on platforms that do not bundle it (e.g. Velocity and BungeeCord).
 */
public final class DatabaseDriverResolver {

    public static final String SQLITE_DRIVER_CLASS = "org.sqlite.JDBC";
    public static final String SQLITE_JAR_NAME = "sqlite-jdbc-3.46.1.0.jar";
    public static final String SQLITE_DOWNLOAD_URL =
            "https://repo1.maven.org/maven2/org/xerial/sqlite-jdbc/3.46.1.0/sqlite-jdbc-3.46.1.0.jar";
    public static final String SQLITE_JDBC_SHA256 =
            "6DC7464E3803648D3FF18A7359BAB6ADF079FCD8495B18991F6F5EDCB8AC6E3B";

    private static final Object LOCK = new Object();
    private static volatile boolean shimRegistered = false;
    private static volatile URLClassLoader sqliteClassLoader;

    public enum DriverResolution {
        ON_CLASSPATH,
        SHIM_REGISTERED
    }

    @FunctionalInterface
    public interface DriverDownloader {
        void download(Path targetFile) throws IOException;
    }

    private DatabaseDriverResolver() {
    }

    public static boolean isSqliteOnClasspath(ClassLoader loader) {
        if (loader == null) {
            return false;
        }
        try {
            Class.forName(SQLITE_DRIVER_CLASS, false, loader);
            return true;
        } catch (ClassNotFoundException e) {
            return false;
        }
    }

    public static DriverResolution ensureSqliteDriver(Path dataDirectory, Logger logger) throws IOException {
        return ensureSqliteDriver(dataDirectory, logger, DatabaseDriverResolver.class.getClassLoader(), DatabaseDriverResolver::downloadDefaultSqliteJar);
    }

    static DriverResolution ensureSqliteDriver(
            Path dataDirectory,
            Logger logger,
            ClassLoader probeLoader,
            DriverDownloader downloader
    ) throws IOException {
        if (isSqliteOnClasspath(probeLoader)) {
            return DriverResolution.ON_CLASSPATH;
        }
        if (shimRegistered) {
            return DriverResolution.SHIM_REGISTERED;
        }

        synchronized (LOCK) {
            if (isSqliteOnClasspath(probeLoader)) {
                return DriverResolution.ON_CLASSPATH;
            }
            if (shimRegistered) {
                return DriverResolution.SHIM_REGISTERED;
            }

            Path libsDir = dataDirectory.resolve("libs");
            Files.createDirectories(libsDir);
            Path jarPath = libsDir.resolve(SQLITE_JAR_NAME);

            if (Files.exists(jarPath)) {
                String actualHash = sha256Hex(jarPath);
                if (!SQLITE_JDBC_SHA256.equalsIgnoreCase(actualHash)) {
                    logger.warning("[Database] Existing " + SQLITE_JAR_NAME + " failed SHA-256 verification; deleting and re-downloading.");
                    Files.deleteIfExists(jarPath);
                }
            }

            if (!Files.exists(jarPath)) {
                logger.info("[Database] SQLite JDBC driver not bundled on this platform. Downloading " + SQLITE_JAR_NAME + " into " + libsDir + " ...");
                Path tempFile = libsDir.resolve(SQLITE_JAR_NAME + ".tmp");
                Files.deleteIfExists(tempFile);
                try {
                    downloader.download(tempFile);
                    String downloadedHash = sha256Hex(tempFile);
                    if (!SQLITE_JDBC_SHA256.equalsIgnoreCase(downloadedHash)) {
                        throw new IOException("SQLite driver SHA-256 checksum mismatch (expected " + SQLITE_JDBC_SHA256 + ", got " + downloadedHash + ")");
                    }
                    Files.move(tempFile, jarPath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                } catch (IOException ex) {
                    Files.deleteIfExists(tempFile);
                    throw ex;
                }
            }

            try {
                sqliteClassLoader = new URLClassLoader(new URL[]{jarPath.toUri().toURL()}, DatabaseDriverResolver.class.getClassLoader());
                Class<?> driverClass = Class.forName(SQLITE_DRIVER_CLASS, true, sqliteClassLoader);
                Driver realDriver = (Driver) driverClass.getDeclaredConstructor().newInstance();
                DriverManager.registerDriver(new DriverShim(realDriver));
                shimRegistered = true;
                return DriverResolution.SHIM_REGISTERED;
            } catch (IOException ioe) {
                throw ioe;
            } catch (Exception e) {
                throw new IOException("Failed to load SQLite JDBC driver from " + jarPath + ": " + e.getMessage(), e);
            }
        }
    }

    public static String sha256Hex(Path file) throws IOException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[8192];
            try (InputStream in = Files.newInputStream(file)) {
                int read;
                while ((read = in.read(buffer)) != -1) {
                    digest.update(buffer, 0, read);
                }
            }
            return HexFormat.of().withUpperCase().formatHex(digest.digest());
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("Unable to compute SHA-256 for " + file, e);
        }
    }

    private static void downloadDefaultSqliteJar(Path tempTarget) throws IOException {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(15))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
        HttpRequest request = HttpRequest.newBuilder(URI.create(SQLITE_DOWNLOAD_URL))
                .timeout(Duration.ofSeconds(60))
                .GET()
                .build();
        try {
            HttpResponse<Path> response = client.send(request, HttpResponse.BodyHandlers.ofFile(tempTarget));
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                throw new IOException("HTTP " + response.statusCode() + " downloading SQLite JDBC driver from " + SQLITE_DOWNLOAD_URL);
            }
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while downloading SQLite JDBC driver", ie);
        }
    }

    private static final class DriverShim implements Driver {
        private final Driver delegate;

        private DriverShim(Driver delegate) {
            this.delegate = delegate;
        }

        @Override
        public boolean acceptsURL(String url) throws SQLException {
            return delegate.acceptsURL(url);
        }

        @Override
        public Connection connect(String url, Properties info) throws SQLException {
            return delegate.connect(url, info);
        }

        @Override
        public int getMajorVersion() {
            return delegate.getMajorVersion();
        }

        @Override
        public int getMinorVersion() {
            return delegate.getMinorVersion();
        }

        @Override
        public DriverPropertyInfo[] getPropertyInfo(String url, Properties info) throws SQLException {
            return delegate.getPropertyInfo(url, info);
        }

        @Override
        public boolean jdbcCompliant() {
            return delegate.jdbcCompliant();
        }

        @Override
        public Logger getParentLogger() throws SQLFeatureNotSupportedException {
            return delegate.getParentLogger();
        }
    }
}
