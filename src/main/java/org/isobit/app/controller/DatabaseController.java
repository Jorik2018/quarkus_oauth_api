package org.isobit.app.controller;

import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.SQLSyntaxErrorException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import javax.sql.DataSource;

import io.quarkus.security.Authenticated;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.json.bind.Jsonb;
import jakarta.json.bind.JsonbBuilder;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;

@Path("/database")
@Authenticated
@Produces(MediaType.APPLICATION_JSON)
public class DatabaseController {

    private static final Logger LOG = Logger.getLogger(DatabaseController.class);
    private static final int DEFAULT_PAGE_SIZE = 50;
    private static final int MAX_PAGE_SIZE = 100;
    private static final int MAX_PAGE = 10_000;
    private static final int QUERY_TIMEOUT_SECONDS = 15;
    private static final int MAX_QUERY_LENGTH = 10_000;
    private static final Pattern SELECT_STATEMENT = Pattern.compile("^SELECT\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern UNSAFE_SELECT_CLAUSE = Pattern.compile(
            "\\b(INTO|LIMIT|OFFSET|SLEEP|BENCHMARK|LOAD_FILE|GET_LOCK|RELEASE_LOCK)\\b|"
                    + "\\bFOR\\s+UPDATE\\b|\\bLOCK\\s+IN\\s+SHARE\\s+MODE\\b",
            Pattern.CASE_INSENSITIVE);

    public record TableInfo(
            String name,
            String catalog,
            String schema,
            String type) {
    }

    @Inject
    DataSource dataSource;

    @GET
    @Path("/tables")
    public Response getTables() {

        List<TableInfo> tables = new ArrayList<>();

        try (Connection connection = dataSource.getConnection()) {

            DatabaseMetaData metadata = connection.getMetaData();

            try (ResultSet rs = metadata.getTables(
                    connection.getCatalog(),
                    null,
                    "%",
                    new String[] { "TABLE" })) {

                while (rs.next()) {
                    tables.add(new TableInfo(
                            rs.getString("TABLE_NAME"),
                            rs.getString("TABLE_CAT"),
                            rs.getString("TABLE_SCHEM"),
                            rs.getString("TABLE_TYPE")));
                }
            }

            return Response.ok(tables).build();

        } catch (Exception e) {
            return Response
                    .serverError()
                    .entity(
                            new ErrorResponse(e.getMessage()))
                    .build();
        }
    }

    public record ErrorResponse(String msg) {
    }

    @GET
    @Path("/table/{name}")
    public Response getTableDetail(
            @jakarta.ws.rs.PathParam("name") String tableName) {

        try (Connection connection = dataSource.getConnection()) {

            DatabaseMetaData metadata = connection.getMetaData();
            String catalog = connection.getCatalog();

            List<Map<String, Object>> columns = new ArrayList<>();
            Set<String> primaryKeys = new HashSet<>();

            // Primary Keys
            try (ResultSet rs = metadata.getPrimaryKeys(
                    catalog,
                    null,
                    tableName)) {
                while (rs.next()) {
                    primaryKeys.add(
                            rs.getString("COLUMN_NAME"));
                }
            }

            // Columnas
            try (ResultSet rs = metadata.getColumns(
                    catalog,
                    null,
                    tableName,
                    "%")) {

                while (rs.next()) {

                    String columnName = rs.getString("COLUMN_NAME");

                    Map<String, Object> column = new LinkedHashMap<>();

                    column.put("name", columnName);
                    column.put(
                            "type",
                            rs.getString("TYPE_NAME"));
                    column.put(
                            "size",
                            rs.getInt("COLUMN_SIZE"));
                    column.put(
                            "decimalDigits",
                            rs.getInt("DECIMAL_DIGITS"));
                    column.put(
                            "nullable",
                            rs.getInt("NULLABLE") == DatabaseMetaData.columnNullable);
                    column.put(
                            "defaultValue",
                            rs.getString("COLUMN_DEF"));
                    column.put(
                            "autoIncrement",
                            "YES".equalsIgnoreCase(
                                    rs.getString("IS_AUTOINCREMENT")));
                    column.put(
                            "primaryKey",
                            primaryKeys.contains(columnName));

                    columns.add(column);
                }
            }

            if (columns.isEmpty()) {
                return Response
                        .status(Response.Status.NOT_FOUND)
                        .entity(Map.of(
                                "msg",
                                "Tabla no encontrada: " + tableName))
                        .build();
            }

            Map<String, Object> result = new LinkedHashMap<>();

            result.put("name", tableName);
            result.put("catalog", catalog);
            result.put("columns", columns);

            return Response.ok(result).build();

        } catch (Exception e) {
            return Response
                    .serverError()
                    .entity(Map.of(
                            "msg",
                            "Error obteniendo tabla: "
                                    + e.getMessage()))
                    .build();
        }
    }

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    //@RolesAllowed("Admin")
    public Response query(Map<String, String> request) {
        if (request == null) {
            return badRequest("El cuerpo de la solicitud es requerido.");
        }

        String sql = request.get("sql");
        String validationError = validateSelect(sql);
        if (validationError != null) {
            return badRequest(validationError);
        }

        int page;
        int size;
        try {
            page = parseBoundedInteger(request.get("page"), 0, 0, MAX_PAGE, "page");
            size = parseBoundedInteger(request.get("size"), DEFAULT_PAGE_SIZE, 1, MAX_PAGE_SIZE, "size");
        } catch (IllegalArgumentException e) {
            return badRequest(e.getMessage());
        }

        int offset = page * size;
        String countSql = "SELECT COUNT(*) FROM (" + sql + ") AS query_count";
        String pageSql = sql + " LIMIT ? OFFSET ?";

        try (Connection connection = dataSource.getConnection()) {
            connection.setReadOnly(true);

            long total;
            try (PreparedStatement statement = connection.prepareStatement(countSql)) {
                statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
                try (ResultSet resultSet = statement.executeQuery()) {
                    if (!resultSet.next()) {
                        throw new SQLException("La consulta de conteo no devolvió resultados.");
                    }
                    total = resultSet.getLong(1);
                }
            }

            List<String> columns = new ArrayList<>();
            List<Map<String, Object>> rows = new ArrayList<>();
            try (PreparedStatement statement = connection.prepareStatement(pageSql)) {
                statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
                statement.setMaxRows(size);
                statement.setInt(1, size);
                statement.setInt(2, offset);

                try (ResultSet resultSet = statement.executeQuery()) {
                    ResultSetMetaData metadata = resultSet.getMetaData();
                    for (int columnIndex = 1; columnIndex <= metadata.getColumnCount(); columnIndex++) {
                        String label = metadata.getColumnLabel(columnIndex);
                        if (label == null || label.isBlank()) {
                            label = "column_" + columnIndex;
                        }
                        String baseLabel = label;
                        int duplicateIndex = 2;
                        while (columns.contains(label)) {
                            label = baseLabel + "_" + duplicateIndex++;
                        }
                        columns.add(label);
                    }

                    while (resultSet.next()) {
                        Map<String, Object> row = new LinkedHashMap<>();
                        for (int columnIndex = 1; columnIndex <= columns.size(); columnIndex++) {
                            row.put(columns.get(columnIndex - 1), toJsonValue(resultSet.getObject(columnIndex)));
                        }
                        rows.add(row);
                    }
                }
            }

            Map<String, Object> meta = new LinkedHashMap<>();
            meta.put("columns", columns);
            meta.put("total", total);
            meta.put("page", page);
            meta.put("size", size);

            Map<String, Object> result = new LinkedHashMap<>();
            result.put("meta", meta);
            result.put("data", rows);

            String json;
            try (Jsonb jsonb = JsonbBuilder.create()) {
                json = jsonb.toJson(result);
            }
            return Response.ok(json, MediaType.APPLICATION_JSON).build();
        } catch (SQLSyntaxErrorException e) {
            LOG.debug("Rejected invalid database query", e);
            return badRequest(exceptionDetails(e, "La consulta SQL no es válida."));
        } catch (SQLException e) {
            LOG.error("Error ejecutando consulta de solo lectura", e);
            return Response.serverError()
                    .entity(Map.of("msg", exceptionDetails(e, "Error ejecutando consulta.")))
                    .build();
        } catch (Exception e) {
            LOG.error("Error serializando o ejecutando la consulta de solo lectura", e);
            return Response.serverError()
                    .entity(Map.of("msg", exceptionDetails(e, "Error ejecutando consulta.")))
                    .build();
        }
    }

    private static String exceptionDetails(Throwable exception, String fallback) {
        Throwable detail = exception;
        while (detail.getCause() != null && detail.getCause() != detail) {
            detail = detail.getCause();
        }

        String message = detail.getMessage();
        if (message == null || message.isBlank()) {
            message = exception.getMessage();
        }
        if (message == null || message.isBlank()) {
            return detail.getClass().getSimpleName().isBlank()
                    ? fallback
                    : detail.getClass().getSimpleName() + ": " + fallback;
        }
        return detail.getClass().getSimpleName() + ": " + message;
    }

    static Object toJsonValue(Object value) {
        if (value instanceof java.sql.Time time) {
            return time.toString();
        }
        if (value instanceof java.sql.Date date) {
            return date.toString();
        }
        if (value instanceof java.sql.Timestamp timestamp) {
            String formatted = timestamp.toString().replace(' ', 'T');
            return formatted.endsWith(".0")
                    ? formatted.substring(0, formatted.length() - 2)
                    : formatted;
        }
        return value;
    }

    private static String validateSelect(String sql) {
        if (sql == null || sql.isBlank()) {
            return "El campo 'sql' es requerido.";
        }

        String query = sql.strip();
        if (query.length() > MAX_QUERY_LENGTH) {
            return "La consulta excede el tamaño máximo permitido.";
        }
        if (!SELECT_STATEMENT.matcher(query).find()) {
            return "Solo se permiten consultas SELECT.";
        }
        if (query.indexOf(';') >= 0
                || query.contains("--")
                || query.contains("/*")
                || query.contains("*/")
                || query.indexOf('#') >= 0) {
            return "La consulta debe ser una sola sentencia sin comentarios.";
        }
        if (UNSAFE_SELECT_CLAUSE.matcher(query.toUpperCase(Locale.ROOT)).find()) {
            return "La consulta incluye una cláusula o función no permitida.";
        }
        return null;
    }

    private static int parseBoundedInteger(
            String value,
            int defaultValue,
            int minimum,
            int maximum,
            String parameterName) {
        if (value == null || value.isBlank()) {
            return defaultValue;
        }

        final int parsed;
        try {
            parsed = Integer.parseInt(value);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("El parámetro '" + parameterName + "' debe ser un entero.");
        }

        if (parsed < minimum || parsed > maximum) {
            throw new IllegalArgumentException(
                    "El parámetro '" + parameterName + "' debe estar entre " + minimum + " y " + maximum + ".");
        }
        return parsed;
    }

    private static Response badRequest(String message) {
        return Response.status(Response.Status.BAD_REQUEST)
                .entity(Map.of("msg", message))
                .build();
    }

}