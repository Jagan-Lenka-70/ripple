package bank.orders;

import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

public class SafeOrderDao {
    private final Connection connection;

    public SafeOrderDao(Connection connection) {
        this.connection = connection;
    }

    public ResultSet findByCustomer(String customer) throws Exception {
        PreparedStatement statement = connection.prepareStatement("SELECT id, total FROM orders WHERE customer = ?");
        statement.setString(1, customer);
        return statement.executeQuery();
    }

    public byte[] fingerprint(byte[] record) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(record);
    }
}
