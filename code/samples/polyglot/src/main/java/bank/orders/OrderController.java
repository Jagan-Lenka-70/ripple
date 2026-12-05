package bank.orders;

import java.sql.ResultSet;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/orders")
public class OrderController {
    private final OrderDao orders;
    private final SafeOrderDao safeOrders;

    public OrderController(OrderDao orders, SafeOrderDao safeOrders) {
        this.orders = orders;
        this.safeOrders = safeOrders;
    }

    @GetMapping("/search")
    @PreAuthorize("isAuthenticated()")
    public ResultSet search(@RequestParam String customer) throws Exception {
        return orders.findByCustomer(customer);
    }

    @GetMapping("/{customer}")
    @PreAuthorize("isAuthenticated()")
    public ResultSet byCustomer(@PathVariable String customer) throws Exception {
        return safeOrders.findByCustomer(customer);
    }

    @GetMapping("/recent")
    public ResultSet recent(@RequestParam String customer) throws Exception {
        return safeOrders.findByCustomer(customer);
    }
}
