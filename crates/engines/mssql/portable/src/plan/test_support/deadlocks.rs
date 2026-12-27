pub const KEY_LOOKUP_XDL: &str = r#"<deadlock-list><deadlock victim="process61">
 <process-list>
  <process id="process61" spid="61" lockMode="S" isolationlevel="read committed (2)" currentdbname="shop" loginname="app" hostname="web-1" clientapp="orders-api" logused="0">
   <executionStack><frame procname="adhoc" line="1">SELECT id, name, segment FROM shop.customers WHERE email = @P1</frame></executionStack>
   <inputbuf>(@P1 nvarchar(200))SELECT id, name, segment FROM shop.customers WHERE email = @P1</inputbuf>
  </process>
  <process id="process64" spid="64" lockMode="X" isolationlevel="read committed (2)" currentdbname="shop" loginname="app" hostname="worker-2" clientapp="billing" logused="1240">
   <executionStack><frame procname="adhoc" line="1">UPDATE shop.customers SET email = @P1 WHERE id = @P2</frame></executionStack>
   <inputbuf />
  </process>
 </process-list>
 <resource-list>
  <keylock hobtid="1" dbid="5" objectname="shop.shop.customers" indexname="ix_customers_email" id="lock1" mode="X">
   <owner-list><owner id="process64" mode="X"/></owner-list>
   <waiter-list><waiter id="process61" mode="S" requestType="wait"/></waiter-list>
  </keylock>
  <keylock hobtid="2" dbid="5" objectname="shop.shop.customers" indexname="PK_customers" id="lock2" mode="S">
   <owner-list><owner id="process61" mode="S"/></owner-list>
   <waiter-list><waiter id="process64" mode="X" requestType="wait"/></waiter-list>
  </keylock>
 </resource-list>
</deadlock></deadlock-list>"#;

pub fn event(at: &str) -> String {
    format!(
        r#"<event name="xml_deadlock_report" timestamp="{at}"><data name="xml_report"><value>{}</value></data></event>"#,
        KEY_LOOKUP_XDL.replace("<deadlock-list>", "").replace("</deadlock-list>", "")
    )
}

/// A graph with everything that a server writes into it: its own numbers and times, a key's hash and what a session sent.
pub fn whole_graph(value: &str) -> String {
    format!(
        r#"<deadlock><victim-list><victimProcess id="process6007a5c28"/></victim-list><process-list>
  <process id="process6007a5c28" taskpriority="5" logused="288" waitresource="KEY: 5:72057594045792256 ({value})" waittime="1891" ownerId="6615" lasttranstarted="2026-10-11T12:04:58.070" lockMode="X" spid="65" ecid="0" lastbatchstarted="2026-10-11T12:04:58.043" clientapp="billing" hostname="worker-2" loginname="app" isolationlevel="read committed (2)" xactid="6615" currentdb="5" currentdbname="shop">
   <executionStack><frame procname="adhoc" line="1">UPDATE dbo.orders SET note = N'{value}' WHERE id = 1</frame></executionStack>
   <inputbuf>UPDATE dbo.orders SET note = N'{value}' WHERE id = 1</inputbuf></process>
  <process id="process6007a4478" logused="288" waitresource="KEY: 5:72057594045857792 ({value})" waittime="4900" ownerId="6602" lasttranstarted="2026-10-11T12:04:55.063" lockMode="X" spid="80" ecid="0" lastbatchstarted="2026-10-11T12:04:55.043" clientapp="orders-api" hostname="web-1" loginname="app" isolationlevel="read committed (2)" xactid="6602" currentdb="5" currentdbname="shop">
   <executionStack><frame procname="adhoc" line="1">DELETE dbo.items WHERE code = N'{value}'</frame></executionStack>
   <inputbuf>DELETE dbo.items WHERE code = N'{value}'</inputbuf></process></process-list>
 <resource-list>
  <keylock hobtid="72057594045792256" dbid="5" objectname="shop.dbo.orders" indexname="PK_orders" id="lock60a4f5b80" mode="X"><owner-list><owner id="process6007a4478" mode="X"/></owner-list><waiter-list><waiter id="process6007a5c28" mode="X" requestType="wait"/></waiter-list></keylock>
  <keylock hobtid="72057594045857792" dbid="5" objectname="shop.dbo.items" indexname="PK_items" id="lock60a4f6280" mode="X"><owner-list><owner id="process6007a5c28" mode="X"/></owner-list><waiter-list><waiter id="process6007a4478" mode="X" requestType="wait"/></waiter-list></keylock>
 </resource-list></deadlock>"#
    )
}
