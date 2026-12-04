package org.isobit.app.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.sql.Date;
import java.sql.Time;
import java.sql.Timestamp;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.util.Map;
import jakarta.json.bind.Jsonb;
import jakarta.json.bind.JsonbBuilder;
import org.junit.jupiter.api.Test;

class DatabaseControllerTest {

    @Test
    void convertsJdbcTemporalValuesToJsonCompatibleStrings() {
        assertEquals("13:45:00", DatabaseController.toJsonValue(Time.valueOf(LocalTime.of(13, 45))));
        assertEquals("2026-12-04", DatabaseController.toJsonValue(Date.valueOf(LocalDate.of(2026, 12, 4))));
        assertEquals(
                "2026-12-04T13:45:00",
                DatabaseController.toJsonValue(
                        Timestamp.valueOf(LocalDateTime.of(2026, 12, 4, 13, 45))));
    }

    @Test
    void preservesNonTemporalAndNullValues() {
        assertEquals(42, DatabaseController.toJsonValue(42));
        assertNull(DatabaseController.toJsonValue(null));
    }

    @Test
    void serializesJdbcTimeAsJsonString() throws Exception {
        Object value = DatabaseController.toJsonValue(Time.valueOf(LocalTime.of(13, 45)));

        try (Jsonb jsonb = JsonbBuilder.create()) {
            assertEquals("{\"time\":\"13:45:00\"}", jsonb.toJson(Map.of("time", value)));
        }
    }
}
