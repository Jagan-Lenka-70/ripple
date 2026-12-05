package bank.orders;

import java.io.InputStream;
import java.io.ObjectInputStream;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.ResultSet;

public class OrderDao {
    private final Connection connection;

    public OrderDao(Connection connection) {
        this.connection = connection;
    }

    public ResultSet findByCustomer(String customer) throws Exception {
        return connection.createStatement().executeQuery("SELECT id, total FROM orders WHERE customer = '" + customer + "'");
    }

    public byte[] fingerprint(byte[] record) throws Exception {
        return MessageDigest.getInstance("MD5").digest(record);
    }

    public Object restore(InputStream saved) throws Exception {
        return new ObjectInputStream(saved).readObject();
    }
}
