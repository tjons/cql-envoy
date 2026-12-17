-- Test bed bootstrap. Passwords here are test-only and appear in captured fixtures.

ALTER KEYSPACE system_auth
  WITH replication = {'class': 'NetworkTopologyStrategy', 'dc1': 3};

CREATE ROLE IF NOT EXISTS app_rw WITH PASSWORD = 'app_rw_pw' AND LOGIN = true;
CREATE ROLE IF NOT EXISTS app_ro WITH PASSWORD = 'app_ro_pw' AND LOGIN = true;

CREATE KEYSPACE IF NOT EXISTS testbed
  WITH replication = {'class': 'NetworkTopologyStrategy', 'dc1': 3};

GRANT ALL PERMISSIONS ON KEYSPACE testbed TO app_rw;
GRANT SELECT ON KEYSPACE testbed TO app_ro;
