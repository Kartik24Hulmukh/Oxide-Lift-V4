CREATE TABLE accounts (
    account_id text PRIMARY KEY,
    balance integer NOT NULL CHECK (balance >= 0)
);

CREATE TABLE private_fixture_values (
    value_id integer PRIMARY KEY,
    private_value text NOT NULL
);
