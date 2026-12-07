package com.mysupadupaiotcompany.device;

import android.content.Context;
import android.util.Log;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Collection;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import android.util.Base64;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;

public class IotClient {
    private static final String TAG = "IotClient";

    private static final String LOCAL_DNS_DOMAIN = "iot-server.lan";
    private static final int SERVER_PORT = 13370;
    private static final String EXPECTED_SERVER_HOSTNAME = "server.mysupadupaiotcompany.com";
    private static final String ALPN_PROTOCOL = "noname/1.0";
    private static final String SERVER_URI_PREFIX = "iot://server/";
    private static final char[] P12_PASSWORD = "changeit".toCharArray();

    public interface StatusCallback {
        void onConnected(long serverId);
        void onDisconnected(String reason);
    }

    private final Context appContext;
    private final DeviceState state;
    private final StatusCallback callback;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final BlockingQueue<Message> sendQueue = new LinkedBlockingQueue<>(64);

    private volatile SSLSocket sslSocket;
    private Thread connectThread;
    private Thread readerThread;
    private Thread writerThread;
    private Thread measurementThread;

    public IotClient(Context context, DeviceState state, StatusCallback callback) {
        this.appContext = context.getApplicationContext();
        this.state = state;
        this.callback = callback;
    }

    public void start() {
        if (!running.compareAndSet(false, true)) return;

        connectThread = new Thread(this::connectAndStartWorkers, "iot-connect");
        connectThread.start();
    }

    public void stop() {
        if (!running.compareAndSet(true, false)) return;

        state.wakeSleepers();

        interruptQuietly(connectThread);
        interruptQuietly(readerThread);
        interruptQuietly(writerThread);
        interruptQuietly(measurementThread);

        final Socket socketToClose = this.sslSocket;
        this.sslSocket = null;
        if (socketToClose != null) {
            new Thread(() -> closeQuietly(socketToClose), "iot-close").start();
        }
    }

    private void connectAndStartWorkers() {
        try {
            SSLContext sslContext = buildSslContext();

            InetAddress resolvedIp = InetAddress.getByName(LOCAL_DNS_DOMAIN);
            Log.i(TAG, "Resolved " + LOCAL_DNS_DOMAIN + " -> " + resolvedIp.getHostAddress());

            Socket rawSocket = new Socket();
            rawSocket.connect(new InetSocketAddress(resolvedIp, SERVER_PORT), 5000);

            SSLSocketFactory factory = sslContext.getSocketFactory();
            SSLSocket socket = (SSLSocket) factory.createSocket(
                    rawSocket, EXPECTED_SERVER_HOSTNAME, SERVER_PORT, true);
            this.sslSocket = socket;

            SSLParameters params = socket.getSSLParameters();
            params.setApplicationProtocols(new String[]{ ALPN_PROTOCOL });
            params.setEndpointIdentificationAlgorithm("HTTPS"); // Enables hostname verification
            socket.setSSLParameters(params);

            socket.startHandshake();

            String negotiatedAlpn = socket.getApplicationProtocol();
            if (!ALPN_PROTOCOL.equals(negotiatedAlpn)) {
                throw new IOException("Unexpected ALPN protocol: " + negotiatedAlpn);
            }

            SSLSession session = socket.getSession();
            HostnameVerifier verifier = HttpsURLConnection.getDefaultHostnameVerifier();
            if (!verifier.verify(EXPECTED_SERVER_HOSTNAME, session)) {
                throw new SSLPeerUnverifiedException(
                        "Hostname verification failed for " + EXPECTED_SERVER_HOSTNAME);
            }

            long serverId = extractServerId(session);
            Log.i(TAG, "TLS handshake succeeded. Connected to Server ID: " + serverId);
            callback.onConnected(serverId);

            DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));

            readerThread = new Thread(() -> runReaderLoop(in), "iot-reader");
            writerThread = new Thread(() -> runWriterLoop(out), "iot-writer");
            measurementThread = new Thread(this::runMeasurementLoop, "iot-measurements");

            readerThread.start();
            writerThread.start();
            measurementThread.start();

        } catch (Exception e) {
            Log.e(TAG, "Connection failed", e);
            failAndStop("Error: " + e.getMessage());
        }
    }

    private SSLContext buildSslContext() throws Exception {
        // Load Root CA from res/raw/ca.crt
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        Certificate caCert;
        try (InputStream caIn = appContext.getResources().openRawResource(R.raw.ca)) {
            caCert = cf.generateCertificate(caIn);
        }

        KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
        trustStore.load(null, null);
        trustStore.setCertificateEntry("root_ca", caCert);

        TrustManagerFactory tmf = TrustManagerFactory.getInstance(
                TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);

        // Load Device Cert + Private Key from res/raw/device.p12
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream p12In = appContext.getResources().openRawResource(R.raw.device)) {
            keyStore.load(p12In, P12_PASSWORD);
        }

        KeyManagerFactory kmf = KeyManagerFactory.getInstance(
                KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, P12_PASSWORD);

        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        return ctx;
    }

    private long extractServerId(SSLSession session) throws Exception {
        Certificate[] peerCerts = session.getPeerCertificates();
        if (peerCerts == null || peerCerts.length == 0) {
            throw new SSLPeerUnverifiedException("Server provided no certificate");
        }

        X509Certificate serverCert = (X509Certificate) peerCerts[0];
        Collection<List<?>> sans = serverCert.getSubjectAlternativeNames();
        if (sans != null) {
            for (List<?> san : sans) {
                Integer type = (Integer) san.get(0);
                // GeneralName type 6 == uniformResourceIdentifier (URI)
                if (type != null && type == 6) {
                    String uri = (String) san.get(1);
                    if (uri != null && uri.startsWith(SERVER_URI_PREFIX)) {
                        String idStr = uri.substring(SERVER_URI_PREFIX.length());
                        try {
                            int parsed = Integer.parseUnsignedInt(idStr, 10);
                            return Integer.toUnsignedLong(parsed);
                        } catch (NumberFormatException ignored) {
                            // Continue searching other SAN entries
                        }
                    }
                }
            }
        }
        throw new IOException("NoValidServerURI in server certificate SAN");
    }

    private void runReaderLoop(DataInputStream in) {
        try {
            while (running.get()) {
                Message msg = Codec.read(in);
                if (msg.getMessageType() != Message.MessageType.COMMAND) {
                    Log.w(TAG, "Ignoring unexpected message tag from server: " + msg.getMessageType().name());
                    continue;
                }

                Message.Command cmd = (Message.Command) msg;
                switch (cmd.getCommandType()) {
                    case SWITCH_TO_ECO:
                        state.setMode(DeviceState.Mode.ECO);
                        Log.i(TAG, "Command received: SWITCH_TO_ECO");
                        break;
                    case SWITCH_TO_NORMAL:
                        state.setMode(DeviceState.Mode.NORMAL);
                        Log.i(TAG, "Command received: SWITCH_TO_NORMAL");
                        break;
                    case SET_MEASUREMENT_DELAY:
                        Message.Command.SetMeasurementDelay smd = 
                            (Message.Command.SetMeasurementDelay) cmd;

                        long delayMs = Integer.toUnsignedLong(smd.getDelay());
                        state.setDelayMs(delayMs);
                        Log.i(TAG, "Command received: SET_MEASUREMENT_DELAY = " + delayMs + " ms");
                        break;
                }

                sendQueue.put(new Message.Command.CommandAck(cmd));
            }
        } catch (Exception e) {
            if (running.get()) {
                Log.e(TAG, "Reader thread error", e);
                failAndStop("Disconnected: " + e.getMessage());
            }
        }
    }

    private void runWriterLoop(DataOutputStream out) {
        try {
            while (running.get()) {
                Message msg = sendQueue.take();
                Codec.write(msg, out);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception e) {
            if (running.get()) {
                Log.e(TAG, "Writer thread error", e);
                failAndStop("Write error: " + e.getMessage());
            }
        }
    }

    private void runMeasurementLoop() {
        try {
            while (running.get()) {
                state.sleepForCurrentDelay();
                if (!running.get()) break;
                long timestamp = LocalDateTime.now().toEpochSecond(ZoneOffset.UTC);

                // Always send temperature, in eco mode skip air pressure to save power
                sendQueue.put(new Message.Measurement(Message.Measurement.SensorType.TEMPERATURE, timestamp, state.getTemperature()));

                if (state.getMode() == DeviceState.Mode.NORMAL) {
                    sendQueue.put(new Message.Measurement(Message.Measurement.SensorType.AIR_PRESSURE, timestamp, state.getAirPressure()));
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void failAndStop(String reason) {
        stop();
        callback.onDisconnected(reason);
    }

    private static void closeQuietly(Socket s) {
        if (s != null) {
            try { 
                s.close(); 
            } catch (IOException ignored) {}
        }
    }

    private static void interruptQuietly(Thread t) {
        if (t != null) {
            t.interrupt();
        }
    }
}
