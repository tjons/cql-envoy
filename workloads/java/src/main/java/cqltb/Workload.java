package cqltb;

import com.datastax.oss.driver.api.core.AllNodesFailedException;
import com.datastax.oss.driver.api.core.CqlIdentifier;
import com.datastax.oss.driver.api.core.CqlSession;
import com.datastax.oss.driver.api.core.auth.AuthenticationException;
import com.datastax.oss.driver.api.core.config.DefaultDriverOption;
import com.datastax.oss.driver.api.core.config.DriverConfigLoader;
import com.datastax.oss.driver.api.core.config.ProgrammaticDriverConfigLoaderBuilder;
import com.datastax.oss.driver.api.core.cql.BatchStatement;
import com.datastax.oss.driver.api.core.cql.BatchStatementBuilder;
import com.datastax.oss.driver.api.core.cql.BoundStatement;
import com.datastax.oss.driver.api.core.cql.DefaultBatchType;
import com.datastax.oss.driver.api.core.cql.PreparedStatement;
import com.datastax.oss.driver.api.core.cql.QueryTrace;
import com.datastax.oss.driver.api.core.cql.ResultSet;
import com.datastax.oss.driver.api.core.cql.Row;
import com.datastax.oss.driver.api.core.cql.SimpleStatement;
import com.datastax.oss.driver.api.core.cql.Statement;
import com.datastax.oss.driver.api.core.metadata.Node;
import com.datastax.oss.driver.api.core.metadata.NodeStateListener;
import com.datastax.oss.driver.api.core.metadata.NodeStateListenerBase;
import com.datastax.oss.driver.api.core.servererrors.InvalidQueryException;
import com.datastax.oss.driver.api.core.servererrors.SyntaxError;
import com.datastax.oss.driver.api.core.servererrors.UnauthorizedException;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.time.LocalDate;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeSet;
import java.util.UUID;

/**
 * Java-driver (4.x) workload: drives a CQL cluster through a fixed sequence of operations to
 * produce protocol fixtures and functional checks for the Envoy CQL proxy. It mirrors
 * workloads/gocql/main.go step for step: handshake/auth, USE, DDL + schema agreement, simple
 * (unprepared) and prepared statements, batches (logged, unlogged, counter, oversized ->
 * warning), paging, LWT, counters, IN, ALLOW FILTERING, token ranges, SAI, INSERT JSON, tracing
 * and the main error classes (syntax, invalid, unauthorized, bad credentials).
 *
 * <p>Driver-specific shapes worth having in fixtures:
 *
 * <ul>
 *   <li>Simple statements keep their values as bound values on the wire (QUERY with the VALUES
 *       flag), positional or named (NAMES_FOR_VALUES flag).
 *   <li>On protocol v5 a statement can carry its own keyspace (WITH_KEYSPACE flag on QUERY /
 *       PREPARE / BATCH), so the keyspace does not have to come from USE.
 *   <li>A PREPARE is repeated on every node (prepare-on-all-nodes, on by default).
 * </ul>
 *
 * <p>Steps that are expected to fail log their error and continue; any unexpected failure exits
 * non-zero.
 */
public final class Workload {
  // Fixed IDs keep fixtures as reproducible as the protocol allows.
  private static final UUID ORDER_A = UUID.fromString("11111111-1111-1111-1111-111111111111");
  private static final UUID ORDER_B = UUID.fromString("22222222-2222-2222-2222-222222222222");
  private static final UUID USER_ID = UUID.fromString("33333333-3333-3333-3333-333333333333");

  private static final String INSERT_LINE =
      "INSERT INTO line_items (tenant_id, order_id, line, sku, qty) VALUES (?, ?, ?, ?, ?)";

  private static String hosts = "172.30.42.11";
  private static int port = 9042;
  private static String dc = "dc1";
  private static int proto = 4;
  private static String compress = "none";
  private static String user = "app_rw";
  private static String pass = "app_rw_pw";
  private static String roUser = "app_ro";
  private static String roPass = "app_ro_pw";
  private static String scenario = "full";
  private static int duration = 600;
  private static int intervalMs = 20;
  private static boolean verbose = false;
  // TLS: off unless --tls-truststore is given. Stores are PKCS12 or JKS.
  private static String tlsTruststore = "";
  private static String tlsKeystore = "";
  private static String tlsStorePass = "";
  private static boolean tlsVerifyHost = true;
  private static boolean tlsReverseDns = false;

  private static boolean failed = false;

  private final CqlSession s;
  private final Map<String, PreparedStatement> prepared = new HashMap<>();

  private Workload(CqlSession s) {
    this.s = s;
  }

  interface Step {
    void run() throws Exception;
  }

  private static void log(String msg) {
    System.err.println(msg);
    System.err.flush();
  }

  /** Runs a step that is expected to succeed. */
  private static void must(String name, Step f) {
    try {
      f.run();
    } catch (Exception e) {
      log(String.format("FAIL  %-28s %s: %s", name, e.getClass().getSimpleName(), e.getMessage()));
      failed = true;
      return;
    }
    log("ok    " + name);
  }

  /** Runs a step that is expected to fail (error-path fixtures). */
  private static void expectErr(String name, Class<? extends Exception> want, Step f) {
    try {
      f.run();
    } catch (Exception e) {
      if (want.isInstance(e)) {
        String m = String.valueOf(e.getMessage());
        log(String.format("ok    %-28s (expected error: %s: %s)", name,
            e.getClass().getSimpleName(), m.substring(0, Math.min(100, m.length()))));
      } else {
        log(String.format("FAIL  %-28s wrong error %s: %s", name, e.getClass().getSimpleName(), e.getMessage()));
        failed = true;
      }
      return;
    }
    log(String.format("FAIL  %-28s expected an error, got none", name));
    failed = true;
  }

  private static CqlSession newSession(String u, String p) {
    ProgrammaticDriverConfigLoaderBuilder cfg =
        DriverConfigLoader.programmaticBuilder()
            .withString(DefaultDriverOption.REQUEST_CONSISTENCY, "LOCAL_QUORUM")
            .withString(DefaultDriverOption.REQUEST_SERIAL_CONSISTENCY, "LOCAL_SERIAL")
            .withDuration(DefaultDriverOption.REQUEST_TIMEOUT, Duration.ofSeconds(10))
            .withDuration(DefaultDriverOption.CONNECTION_CONNECT_TIMEOUT, Duration.ofSeconds(10))
            .withDuration(DefaultDriverOption.CONNECTION_INIT_QUERY_TIMEOUT, Duration.ofSeconds(10))
            .withDuration(DefaultDriverOption.CONTROL_CONNECTION_TIMEOUT, Duration.ofSeconds(10))
            .withDuration(DefaultDriverOption.REQUEST_TRACE_INTERVAL, Duration.ofMillis(200))
            .withInt(DefaultDriverOption.REQUEST_TRACE_ATTEMPTS, 50)
            .withInt(DefaultDriverOption.CONNECTION_POOL_LOCAL_SIZE, 1);
    if (proto != 0) {
      // Explicit version: the driver does not negotiate.
      cfg = cfg.withString(DefaultDriverOption.PROTOCOL_VERSION, "V" + proto);
    }
    if (!compress.equals("none")) {
      cfg = cfg.withString(DefaultDriverOption.PROTOCOL_COMPRESSION, compress);
    }
    if (!tlsTruststore.isEmpty()) {
      // The driver's own factory, as an application would configure it in application.conf
      // (advanced.ssl-engine-factory). The chain is always verified against the truststore.
      // With hostname-validation the JDK checks the certificate against the name the driver
      // gives the SSLEngine: the address of the connection (contact point or discovered peer),
      // or, with allow-dns-reverse-lookup-san (the driver's default, true), whatever reverse
      // DNS answers for that address. The driver has no setting for a fixed server name.
      cfg = cfg.withString(DefaultDriverOption.SSL_ENGINE_FACTORY_CLASS, "DefaultSslEngineFactory")
          .withString(DefaultDriverOption.SSL_TRUSTSTORE_PATH, tlsTruststore)
          .withString(DefaultDriverOption.SSL_TRUSTSTORE_PASSWORD, tlsStorePass)
          .withBoolean(DefaultDriverOption.SSL_HOSTNAME_VALIDATION, tlsVerifyHost)
          .withBoolean(DefaultDriverOption.SSL_ALLOW_DNS_REVERSE_LOOKUP_SAN, tlsReverseDns);
      if (!tlsKeystore.isEmpty()) {
        cfg = cfg.withString(DefaultDriverOption.SSL_KEYSTORE_PATH, tlsKeystore)
            .withString(DefaultDriverOption.SSL_KEYSTORE_PASSWORD, tlsStorePass);
      }
    }
    var b = CqlSession.builder()
        .withConfigLoader(cfg.build())
        .withLocalDatacenter(dc)
        .withAuthCredentials(u, p)
        .withKeyspace("testbed");
    if (scenario.equals("failover")) {
      b = b.withNodeStateListener(STATE_LOGGER);
    }
    for (String h : hosts.split(",")) {
      b.addContactPoint(new InetSocketAddress(h, port));
    }
    return b.build();
  }

  private PreparedStatement prep(String cql) {
    return prepared.computeIfAbsent(cql, s::prepare);
  }

  /** Prepared statement: PREPARE once, then EXECUTE. */
  private ResultSet pexec(String cql, Object... values) {
    return s.execute(prep(cql).bind(values));
  }

  private static int count(ResultSet rs) {
    int n = 0;
    for (Row ignored : rs) {
      n++;
    }
    return n;
  }

  private boolean v5() {
    return s.getContext().getProtocolVersion().getCode() >= 5;
  }

  private void schema() {
    // DDL goes out as unprepared QUERY; the driver then waits for schema agreement and
    // refreshes its metadata over the control connection.
    for (String t : new String[] {"line_items", "users", "page_views"}) {
      must("drop " + t, () -> s.execute("DROP TABLE IF EXISTS " + t));
    }
    // Composite partition key: the shape partition-key authz must handle.
    must("create line_items", () -> s.execute(
        "CREATE TABLE line_items ("
            + " tenant_id text, order_id uuid, line int, sku text, qty int,"
            + " PRIMARY KEY ((tenant_id, order_id), line))"));
    must("create users", () -> s.execute("CREATE TABLE users (id uuid PRIMARY KEY, name text, email text)"));
    must("create users SAI index", () -> s.execute("CREATE INDEX users_email_idx ON users (email) USING 'sai'"));
    must("create page_views", () -> s.execute(
        "CREATE TABLE page_views ("
            + " tenant_id text, day date, hits counter, PRIMARY KEY (tenant_id, day))"));
  }

  private void writes() {
    must("insert prepared", () -> {
      for (int i = 1; i <= 25; i++) {
        pexec(INSERT_LINE, "acme", ORDER_A, i, "sku-" + i, i % 5);
      }
      pexec(INSERT_LINE, "globex", ORDER_B, 1, "sku-g", 7);
    });
    // Simple statements: literals only, positional values, named values. The last two keep
    // their values out of the query string (QUERY with bound values).
    must("insert simple (literals)", () -> s.execute(
        "INSERT INTO line_items (tenant_id, order_id, line, sku, qty) "
            + "VALUES ('initech', 22222222-2222-2222-2222-222222222222, 1, 'sku-i', 9)"));
    must("insert simple (positional)", () -> s.execute(
        SimpleStatement.newInstance(INSERT_LINE, "initech", ORDER_B, 2, "sku-i2", 8)));
    must("insert simple (named)", () -> s.execute(
        SimpleStatement.builder(
                "INSERT INTO line_items (tenant_id, order_id, line, sku, qty) "
                    + "VALUES (:tenant, :order_id, :line, :sku, :qty)")
            .addNamedValue("tenant", "initech")
            .addNamedValue("order_id", ORDER_B)
            .addNamedValue("line", 3)
            .addNamedValue("sku", "sku-i3")
            .addNamedValue("qty", 7)
            .build()));
    must("insert json", () -> pexec("INSERT INTO users JSON ?",
        String.format("{\"id\": \"%s\", \"name\": \"Ada\", \"email\": \"ada@example.com\"}", USER_ID)));
    must("update prepared", () -> pexec(
        "UPDATE line_items SET qty = ? WHERE tenant_id = ? AND order_id = ? AND line = ?", 42, "acme", ORDER_A, 1));
    must("delete prepared", () -> pexec(
        "DELETE FROM line_items WHERE tenant_id = ? AND order_id = ? AND line = ?", "acme", ORDER_A, 25));
  }

  private void reads() {
    must("select paged (page size 5)", () -> {
      Statement<?> st = prep("SELECT line, sku, qty FROM line_items WHERE tenant_id = ? AND order_id = ?")
          .bind("acme", ORDER_A).setPageSize(5);
      int n = count(s.execute(st));
      if (n != 24) {
        throw new IllegalStateException("got " + n + " rows, want 24");
      }
    });
    must("select paged simple (page 10)", () -> {
      Statement<?> st = SimpleStatement.newInstance(
          "SELECT line, sku, qty FROM line_items WHERE tenant_id = ? AND order_id = ?", "acme", ORDER_A)
          .setPageSize(10);
      int n = count(s.execute(st));
      if (n != 24) {
        throw new IllegalStateException("got " + n + " rows, want 24");
      }
    });
    must("select IN on partition key", () -> count(pexec(
        "SELECT * FROM line_items WHERE tenant_id = ? AND order_id IN (?, ?)", "acme", ORDER_A, ORDER_B)));
    must("select ALLOW FILTERING scan", () -> count(pexec(
        "SELECT * FROM line_items WHERE qty > ? ALLOW FILTERING", 3)));
    must("select token range", () -> count(pexec(
        "SELECT * FROM line_items WHERE token(tenant_id, order_id) > ? LIMIT 5", -9223372036854775807L)));
    must("select via SAI index", () -> count(pexec("SELECT * FROM users WHERE email = ?", "ada@example.com")));
    must("select json", () -> count(pexec("SELECT JSON * FROM users WHERE id = ?", USER_ID)));
    if (v5()) {
      // v5 only: keyspace carried per request instead of by USE.
      must("select with per-request keyspace", () -> count(s.execute(
          SimpleStatement.newInstance("SELECT * FROM users WHERE id = ?", USER_ID)
              .setKeyspace(CqlIdentifier.fromCql("testbed")))));
    }
  }

  private void batches() {
    PreparedStatement ins = prep(INSERT_LINE);
    must("logged batch", () -> s.execute(
        BatchStatement.newInstance(DefaultBatchType.LOGGED,
            ins.bind("acme", ORDER_B, 1, "b-1", 1),
            ins.bind("acme", ORDER_B, 2, "b-2", 2),
            prep("UPDATE users SET name = ? WHERE id = ?").bind("Ada L.", USER_ID))));
    must("unlogged batch", () -> s.execute(
        BatchStatement.newInstance(DefaultBatchType.UNLOGGED,
            ins.bind("acme", ORDER_B, 3, "b-3", 3),
            SimpleStatement.newInstance(
                "INSERT INTO line_items (tenant_id, order_id, line, sku, qty) "
                    + "VALUES ('acme', 22222222-2222-2222-2222-222222222222, 4, 'b-4', 4)"),
            SimpleStatement.newInstance(INSERT_LINE, "acme", ORDER_B, 5, "b-5", 5))));
    // Above batch_size_warn_threshold (5 KiB) and spanning several partitions (Cassandra skips
    // the size check for single-partition batches): the response carries the warning flag.
    must("oversized batch (warning)", () -> {
      BatchStatementBuilder b = BatchStatement.builder(DefaultBatchType.UNLOGGED);
      String pad = "x".repeat(400);
      for (int i = 100; i < 120; i++) {
        b.addStatement(ins.bind("bulk-" + i, ORDER_A, i, pad, 0));
      }
      ResultSet rs = s.execute(b.build());
      // Warnings exist from protocol v4 on.
      if (s.getContext().getProtocolVersion().getCode() >= 4 && rs.getExecutionInfo().getWarnings().isEmpty()) {
        throw new IllegalStateException("expected a server warning");
      }
    });
  }

  private void lwtAndCounters() {
    String lwt = "INSERT INTO users (id, name, email) VALUES (?, ?, ?) IF NOT EXISTS";
    must("LWT insert (applied)", () -> {
      if (!pexec(lwt, UUID.fromString("44444444-4444-4444-4444-444444444444"), "Grace", "grace@example.com")
          .wasApplied()) {
        throw new IllegalStateException("expected applied=true");
      }
    });
    // Not applied: the response returns the existing row (the "LWT read leak").
    must("LWT insert (not applied)", () -> {
      if (pexec(lwt, USER_ID, "Mallory", "m@example.com").wasApplied()) {
        throw new IllegalStateException("expected applied=false");
      }
    });
    must("LWT update (IF name = ?)", () -> {
      if (!pexec("UPDATE users SET name = ? WHERE id = ? IF name = ?", "Ada Lovelace", USER_ID, "Ada L.")
          .wasApplied()) {
        throw new IllegalStateException("expected applied=true");
      }
    });
    must("counter update", () -> s.execute(counter("UPDATE page_views SET hits = hits + 1", "acme", 1)));
    must("counter batch", () -> s.execute(
        BatchStatement.newInstance(DefaultBatchType.COUNTER,
            counter("UPDATE page_views SET hits = hits + 2", "acme", 2),
            counter("UPDATE page_views SET hits = hits + 3", "globex", 2))));
    must("counter read", () -> count(s.execute(counter("SELECT hits FROM page_views", "acme", 2))));
  }

  /** Prepared statement on page_views restricted to one tenant and day of December 2026. */
  private BoundStatement counter(String head, String tenant, int dayOfMonth) {
    LocalDate day = LocalDate.of(2026, 12, dayOfMonth);
    if (s.getContext().getProtocolVersion().getCode() >= 4) {
      return prep(head + " WHERE tenant_id = ? AND day = ?").bind(tenant, day);
    }
    // Protocol v3 has no date type (the server describes the column as a custom type the
    // driver has no codec for), so the date stays a literal there.
    return prep(head + " WHERE tenant_id = ? AND day = '" + day + "'").bind(tenant);
  }

  private void tracing() {
    must("traced select", () -> {
      ResultSet rs = s.execute(prep("SELECT * FROM users WHERE id = ?").bind(USER_ID).setTracing(true));
      count(rs);
      QueryTrace trace = rs.getExecutionInfo().getQueryTrace();
      if (verbose) {
        trace.getEvents().forEach(e -> log("      trace " + e.getSourceAddress() + " " + e.getActivity()));
      }
    });
  }

  private void errorPaths() {
    expectErr("syntax error", SyntaxError.class, () -> s.execute("SELEC * FROM users"));
    expectErr("invalid (no such table)", InvalidQueryException.class, () -> s.execute(
        SimpleStatement.newInstance("SELECT * FROM no_such_table WHERE id = ?", USER_ID)));
    expectErr("invalid on PREPARE", InvalidQueryException.class,
        () -> s.prepare("SELECT * FROM no_such_table WHERE id = ?"));
  }

  private void useKeyspace() {
    // Explicit USE on top of the keyspace set at connect. The driver logs a warning (it
    // prefers per-session keyspaces) but honours it: it sees the Set_keyspace result and
    // replays the USE on every pooled connection.
    must("USE system", () -> s.execute("USE system"));
    must("select local (after USE)", () -> count(s.execute("SELECT cluster_name FROM local")));
    must("USE testbed", () -> s.execute("USE testbed"));
  }

  private static void unauthorized() {
    CqlSession ro;
    try {
      ro = newSession(roUser, roPass);
    } catch (Exception e) {
      log("FAIL  connect as " + roUser + ": " + e);
      failed = true;
      return;
    }
    try (ro) {
      must("read as read-only role", () -> count(ro.execute(
          ro.prepare("SELECT * FROM users WHERE id = ?").bind(USER_ID))));
      expectErr("write as read-only role", UnauthorizedException.class, () -> ro.execute(
          ro.prepare("INSERT INTO users (id, name) VALUES (?, ?)")
              .bind(UUID.fromString("55555555-5555-5555-5555-555555555555"), "Eve")));
    }
  }

  private static void evt(String msg) {
    log("EVT " + System.currentTimeMillis() + " " + msg);
  }

  private static final NodeStateListener STATE_LOGGER = new NodeStateListenerBase() {
    @Override
    public void onUp(Node node) {
      evt("up " + node.getEndPoint());
    }

    @Override
    public void onDown(Node node) {
      evt("down " + node.getEndPoint());
    }

    @Override
    public void onAdd(Node node) {
      evt("added " + node.getEndPoint());
    }

    @Override
    public void onRemove(Node node) {
      evt("removed " + node.getEndPoint());
    }
  };

  /**
   * One prepared read after another for --duration seconds, reporting what the driver sees, for
   * scripts/proxied.sh failover (which kills a node meanwhile). Lines are
   * "EVT &lt;epoch ms&gt; &lt;kind&gt; ...": ready hosts=n; down addr / up addr (the driver's view of a host
   * changed); err ms error (a request failed after ms); tick ok=n err=n max_ms=x (once a second);
   * first addr (addr answered a request, its first or the first in over a second); idle addr ms
   * (addr has answered nothing for a second; its last answer was at epoch ms).
   * The table testbed.failover_probe is created by the harness.
   */
  private static void failover(CqlSession s) throws InterruptedException {
    evt("ready hosts=" + s.getMetadata().getNodes().size());
    PreparedStatement ps = s.prepare("SELECT v FROM failover_probe WHERE id = ?");
    long end = System.currentTimeMillis() + duration * 1000L;
    long nextTick = System.currentTimeMillis() + 1000;
    int ok = 0;
    int errs = 0;
    int i = 0;
    double maxMs = 0;
    Map<String, Long> last = new HashMap<>(); // when each host last answered
    Map<String, Boolean> idle = new HashMap<>();
    while (System.currentTimeMillis() < end) {
      long start = System.nanoTime();
      Exception failure = null;
      try {
        ResultSet rs = s.execute(ps.bind(i % 64));
        ok++;
        Node coordinator = rs.getExecutionInfo().getCoordinator();
        if (coordinator != null) {
          String h = coordinator.getEndPoint().toString();
          long now = System.currentTimeMillis();
          if (now - last.getOrDefault(h, 0L) > 1000) {
            evt("first " + h);
          }
          last.put(h, now);
          idle.put(h, false);
        }
      } catch (Exception e) {
        failure = e;
        errs++;
      }
      double ms = (System.nanoTime() - start) / 1e6;
      if (failure != null) {
        String m = String.valueOf(failure.getMessage()).replaceAll("\\s+", " ");
        evt(String.format("err %.1f %s: %s", ms, failure.getClass().getSimpleName(),
            m.substring(0, Math.min(200, m.length()))));
      }
      i++;
      maxMs = Math.max(maxMs, ms);
      long now = System.currentTimeMillis();
      for (Map.Entry<String, Long> e : last.entrySet()) {
        if (now - e.getValue() > 1000 && !idle.getOrDefault(e.getKey(), false)) {
          evt("idle " + e.getKey() + " " + e.getValue());
          idle.put(e.getKey(), true);
        }
      }
      if (System.currentTimeMillis() > nextTick) {
        evt(String.format("tick ok=%d err=%d max_ms=%.1f", ok, errs, maxMs));
        ok = 0;
        errs = 0;
        maxMs = 0;
        nextTick += 1000;
      }
      Thread.sleep(intervalMs);
    }
  }

  private static void parseArgs(String[] a) {
    for (int i = 0; i < a.length; i++) {
      String k = a[i].replaceFirst("^--?", "");
      if (k.equals("v") || k.equals("verbose")) {
        verbose = true;
        continue;
      }
      if (i + 1 >= a.length) {
        usage("missing value for " + a[i]);
      }
      String v = a[++i];
      switch (k) {
        case "hosts" -> hosts = v;
        case "port" -> port = Integer.parseInt(v);
        case "dc" -> dc = v;
        case "proto" -> proto = Integer.parseInt(v);
        case "compress" -> compress = v;
        case "user" -> user = v;
        case "pass" -> pass = v;
        case "ro-user" -> roUser = v;
        case "ro-pass" -> roPass = v;
        case "scenario" -> scenario = v;
        case "duration" -> duration = Integer.parseInt(v);
        case "interval-ms" -> intervalMs = Integer.parseInt(v);
        case "tls-truststore" -> tlsTruststore = v;
        case "tls-keystore" -> tlsKeystore = v;
        case "tls-store-pass" -> tlsStorePass = v;
        case "tls-verify-host" -> tlsVerifyHost = Boolean.parseBoolean(v);
        case "tls-reverse-dns" -> tlsReverseDns = Boolean.parseBoolean(v);
        default -> usage("unknown flag " + a[i - 1]);
      }
    }
    if (!compress.matches("none|snappy|lz4")) {
      usage("unknown --compress " + compress);
    }
    if (!scenario.matches("full|badcreds|handshake|failover")) {
      usage("unknown --scenario " + scenario);
    }
  }

  private static void usage(String err) {
    log(err);
    log("usage: java-workload [--hosts h1,h2] [--port 9042] [--dc dc1] [--proto 0|3|4|5]"
        + " [--compress none|snappy|lz4] [--user u] [--pass p] [--ro-user u] [--ro-pass p]"
        + " [--scenario full|badcreds|handshake|failover] [--duration s] [--interval-ms n] [-v]"
        + " [--tls-truststore ca.p12 [--tls-keystore client.p12] --tls-store-pass pw"
        + " [--tls-verify-host true|false] [--tls-reverse-dns true|false]]");
    System.exit(2);
  }

  public static void main(String[] argv) throws InterruptedException {
    parseArgs(argv);
    if (verbose) {
      System.setProperty("org.slf4j.simpleLogger.log.com.datastax.oss.driver", "debug");
    } else {
      // Expected failures (bad credentials, rejected USE warning) are reported by the steps.
      System.setProperty("org.slf4j.simpleLogger.log.com.datastax.oss.driver", "error");
    }

    if (scenario.equals("badcreds")) {
      try (CqlSession bad = newSession(user, "definitely-wrong")) {
        log("FAIL  bad credentials were accepted");
        System.exit(1);
      } catch (AllNodesFailedException | AuthenticationException e) {
        String m = String.valueOf(e.getMessage());
        log("ok    bad credentials rejected: " + e.getClass().getSimpleName() + ": "
            + m.substring(0, Math.min(200, m.length())));
      }
      return;
    }

    CqlSession session;
    try {
      session = newSession(user, pass);
    } catch (Exception e) {
      log("FAIL  connect: " + e.getClass().getSimpleName() + ": " + e.getMessage());
      System.exit(1);
      return;
    }
    try (session) {
      TreeSet<String> eps = new TreeSet<>();
      for (Node n : session.getMetadata().getNodes().values()) {
        eps.add(n.getEndPoint().toString());
      }
      log(String.format("ok    connect (protocol %s, %d hosts: %s)",
          session.getContext().getProtocolVersion(), eps.size(), eps));
      if (scenario.equals("handshake")) {
        log("ok    handshake");
        return;
      }
      if (scenario.equals("failover")) {
        failover(session);
        log("workload complete");
        return;
      }
      Workload w = new Workload(session);
      w.schema();
      w.writes();
      w.reads();
      w.batches();
      w.lwtAndCounters();
      w.tracing();
      w.errorPaths();
      w.useKeyspace();
      unauthorized();
    }
    if (failed) {
      System.exit(1);
    }
    log("workload complete");
  }
}
