package com.mysupadupaiotcompany.device;

import android.os.Bundle;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

public class MainActivity extends AppCompatActivity {

    private TextView tvStatus;
    private TextView tvMode;
    private TextView tvDelay;
    private EditText etTemperature;
    private EditText etAirPressure;
    private Button btnToggleConnect;

    private DeviceState deviceState;
    private IotClient iotClient;
    private boolean connectedOrConnecting = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        tvStatus = findViewById(R.id.tvStatus);
        tvMode = findViewById(R.id.tvMode);
        tvDelay = findViewById(R.id.tvDelay);
        etTemperature = findViewById(R.id.etTemperature);
        etAirPressure = findViewById(R.id.etAirPressure);
        Button btnApply = findViewById(R.id.btnApplyMeasurements);
        btnToggleConnect = findViewById(R.id.btnToggleConnect);

        deviceState = new DeviceState();
        deviceState.setListener((mode, delayMs) -> runOnUiThread(() -> {
            tvMode.setText("Mode: " + mode.name());
            tvDelay.setText("Measurement Delay: " + delayMs + " ms");
        }));

        iotClient = new IotClient(this, deviceState, new IotClient.StatusCallback() {
            @Override
            public void onConnected(long serverId) {
                runOnUiThread(() -> {
                    tvStatus.setText("Status: Connected (Server ID: " + serverId + ")");
                    btnToggleConnect.setText("Disconnect");
                });
            }

            @Override
            public void onDisconnected(String reason) {
                runOnUiThread(() -> {
                    connectedOrConnecting = false;
                    tvStatus.setText("Status: " + reason);
                    btnToggleConnect.setText("Connect");
                });
            }
        });

        btnApply.setOnClickListener(v -> {
            try {
                double temp = Double.parseDouble(etTemperature.getText().toString().trim());
                double pressure = Double.parseDouble(etAirPressure.getText().toString().trim());
                deviceState.setTemperature(temp);
                deviceState.setAirPressure(pressure);
                Toast.makeText(this, "Measurements updated", Toast.LENGTH_SHORT).show();
            } catch (NumberFormatException e) {
                Toast.makeText(this, "Invalid number format", Toast.LENGTH_SHORT).show();
            }
        });

        btnToggleConnect.setOnClickListener(v -> {
            if (!connectedOrConnecting) {
                connectedOrConnecting = true;
                tvStatus.setText("Status: Connecting...");
                btnToggleConnect.setText("Disconnect");
                iotClient.start();
            } else {
                connectedOrConnecting = false;
                iotClient.stop();
                tvStatus.setText("Status: Disconnected");
                btnToggleConnect.setText("Connect");
            }
        });
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        iotClient.stop();
    }
}
