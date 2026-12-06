package com.mysupadupaiotcompany.device;

public class DeviceState {

    public enum Mode {
        NORMAL,
        ECO
    }

    public interface Listener {
        void onStateChanged(Mode mode, long delayMs);
    }

    private final Object delayLock = new Object();

    private volatile Mode mode = Mode.NORMAL;
    private volatile long delayMs = 2000; // default 2000 ms
    private volatile double temperature = 22.5;
    private volatile double airPressure = 1013.25;
    private volatile Listener listener;

    public void setListener(Listener listener) {
        this.listener = listener;
    }

    public Mode getMode() {
        return mode;
    }

    public long getDelayMs() {
        return delayMs;
    }

    public double getTemperature() {
        return temperature;
    }

    public double getAirPressure() {
        return airPressure;
    }

    public void setTemperature(double temperature) {
        this.temperature = temperature;
    }

    public void setAirPressure(double airPressure) {
        this.airPressure = airPressure;
    }

    public void setMode(Mode newMode) {
        this.mode = newMode;
        notifyListener();
    }

    public void setDelayMs(long newDelayMs) {
        long clamped = Math.max(100, newDelayMs);
        synchronized (delayLock) {
            this.delayMs = clamped;
            delayLock.notifyAll();
        }
        notifyListener();
    }

    public void sleepForCurrentDelay() throws InterruptedException {
        synchronized (delayLock) {
            long waitTime = this.delayMs;
            delayLock.wait(waitTime);
        }
    }

    public void wakeSleepers() {
        synchronized (delayLock) {
            delayLock.notifyAll();
        }
    }

    private void notifyListener() {
        Listener l = this.listener;
        if (l != null) {
            l.onStateChanged(this.mode, this.delayMs);
        }
    }
}
