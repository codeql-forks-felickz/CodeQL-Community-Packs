using System;
using System.Data;
using System.Data.OleDb;
using System.Data.SqlClient;

namespace Bank
{
    // Account page that trusts a client-side `amUserId` cookie and an
    // `listAccounts` request parameter to decide which records to show.
    public class Account : System.Web.UI.Page
    {
        protected void Page_Load(object sender, EventArgs e)
        {
            if (!Convert.ToBoolean(Session["authenticated"]))
            {
                return;
            }

            string thisUser = Request.Cookies["amUserId"].Value; // $ Source
            GetAccounts(thisUser);

            string userAccount = Request.Params["listAccounts"]; // $ Source
            GetBalance(userAccount);

            string legacyUserId = Request.Params["user-id"]; // $ Source
            GetAccounts(legacyUserId);

            // Not an identifier: not a direct object reference.
            string sortOrder = Request.Params["sortKey"];
            GetSorted(sortOrder);
            string underscoredSortOrder = Request.Params["sort_key"];
            GetSorted(underscoredSortOrder);
            int page_number = int.Parse(Request.Params["page_number"]);
            string api_key = Request.Params["api_key"];
            UsePaginationAndCredential(page_number, api_key);
        }

        private void GetAccounts(string userId)
        {
            OleDbConnection myConnection = new OleDbConnection();
            string query = "SELECT accountid, acct_type From accounts WHERE userid = " + userId;
            OleDbDataAdapter myAccount = new OleDbDataAdapter(query, myConnection); // $ Alert
            myAccount.Fill(new DataSet(), "accounts");
        }

        private void GetBalance(string accountNumber)
        {
            OleDbConnection myConnection = new OleDbConnection();
            string query = "SELECT SUM(amount) AS Balance FROM transactions WHERE accountid=" + accountNumber;
            OleDbDataAdapter myBalance = new OleDbDataAdapter(query, myConnection); // $ Alert
            myBalance.Fill(new DataSet(), "balance");
        }

        private void GetSorted(string column)
        {
            OleDbConnection myConnection = new OleDbConnection();
            OleDbDataAdapter adapter = new OleDbDataAdapter("SELECT * FROM rates ORDER BY " + column, myConnection);
            adapter.Fill(new DataSet(), "rates");
        }

        private void UsePaginationAndCredential(int page_number, string api_key)
        {
            SqlCommand paging = new SqlCommand(
                "SELECT * FROM users ORDER BY id OFFSET @page_number ROWS",
                new SqlConnection()
            );
            paging.Parameters.AddWithValue("@page_number", page_number);
            paging.ExecuteNonQuery();

            SqlCommand credentialCheck = new SqlCommand(
                "SELECT * FROM api_keys WHERE api_key = @api_key",
                new SqlConnection()
            );
            credentialCheck.Parameters.AddWithValue("@api_key", api_key);
            credentialCheck.ExecuteNonQuery();
        }
    }

    // Safe counterpart: the user is taken from the server-side session and the
    // requested account is checked against the accounts that user owns.
    public class SafeAccount : System.Web.UI.Page
    {
        protected void Page_Load(object sender, EventArgs e)
        {
            string thisUser = (string)Session["userId"];
            string userAccount = Request.Params["listAccounts"];
            if (!UserOwnsAccount(thisUser, userAccount))
            {
                return;
            }
            OleDbConnection myConnection = new OleDbConnection();
            OleDbDataAdapter adapter = new OleDbDataAdapter("SELECT * FROM transactions WHERE accountid=" + userAccount, myConnection);
            adapter.Fill(new DataSet(), "balance");
        }

        private bool UserOwnsAccount(string user, string account) => false;
    }

    public class MoneyTransfer
    {
        public string debitAccount;
        public string creditAccount;
        public double transferAmount;
    }

    public class Services
    {
        public string TransferBalance(MoneyTransfer t)
        {
            SqlConnection connection = new SqlConnection();
            SqlCommand command = new SqlCommand("UPDATE accounts SET balance = balance - @amount WHERE accountid = @debit", connection);
            command.Parameters.AddWithValue("@debit", t.debitAccount); // $ Alert
            command.Parameters.AddWithValue("@credit", t.creditAccount);
            command.Parameters.AddWithValue("@amount", t.transferAmount);
            command.ExecuteNonQuery();
            return "ok";
        }
    }

    // Transfer page that moves money out of any `debitAccount` supplied by the client.
    public class Transfer : System.Web.UI.Page
    {
        protected void Page_Load(object sender, EventArgs e)
        {
            string debitAccount = this.Request.Params["debitAccount"]; // $ Source
            string creditAccount = this.Request.Params["creditAccount"];
            string transferAmount = this.Request.Params["transferAmount"];

            MoneyTransfer myTransaction = new MoneyTransfer();
            myTransaction.debitAccount = debitAccount;
            myTransaction.creditAccount = creditAccount;
            myTransaction.transferAmount = Convert.ToDouble(transferAmount);
            new Services().TransferBalance(myTransaction);
        }
    }

    // Safe counterpart: the debit account is verified to belong to the
    // authenticated principal before the transfer is executed.
    public class SafeTransfer : System.Web.UI.Page
    {
        protected void Page_Load(object sender, EventArgs e)
        {
            string debitAccount = this.Request.Params["debitAccount"];
            if (!AccountBelongsTo(debitAccount, User.Identity.Name))
            {
                return;
            }
            MoneyTransfer myTransaction = new MoneyTransfer();
            myTransaction.debitAccount = debitAccount;
            new Services().TransferBalance(myTransaction);
        }

        private bool AccountBelongsTo(string account, string user) => false;
    }

    public class ParameterUse
    {
        public void CheckParameters(System.Web.UI.Page page, SqlConnection connection, string dynamicSql)
        {
            string invoiceId = page.Request.Params["invoiceId"]; // $ Source

            SqlCommand knownQuery = new SqlCommand("SELECT * FROM invoices WHERE status = @status", connection);
            knownQuery.Parameters.AddWithValue("@invoiceId", invoiceId);

            SqlCommand insert = new SqlCommand("INSERT INTO invoices (invoice_id) VALUES (@invoiceId)", connection);
            insert.Parameters.AddWithValue("@invoiceId", invoiceId);

            string insertOnlyId = page.Request.Params["insertOnlyId"]; // $ Source
            SqlCommand simpleInsert = new SqlCommand(
                "INSERT INTO invoices (invoice_id) VALUES (@invoiceId)",
                connection
            );
            simpleInsert.Parameters.AddWithValue("@invoiceId", insertOnlyId);
            simpleInsert.ExecuteNonQuery();

            string insertTextId = page.Request.Params["insertTextId"]; // $ Source
            SqlCommand insertTextCommand = new SqlCommand(
                "INSERT INTO invoices (invoice_id) VALUES (" + int.Parse(insertTextId) + ")",
                connection
            );
            insertTextCommand.ExecuteNonQuery();

            SqlCommand unknownQuery = new SqlCommand(dynamicSql, connection);
            unknownQuery.Parameters.AddWithValue("@invoiceId", invoiceId); // $ Alert

            SqlCommand storedProcedure = new SqlCommand("SELECT * FROM invoices WHERE status = @status", connection);
            storedProcedure.CommandType = System.Data.CommandType.StoredProcedure;
            storedProcedure.Parameters.AddWithValue("@invoiceId", invoiceId); // $ Alert

            string reassignedInvoiceId = page.Request.Params["reassignedInvoiceId"]; // $ Source
            SqlCommand changedCommandText = new SqlCommand("SELECT 1", connection);
            changedCommandText.CommandText = "SELECT * FROM invoices WHERE id = @invoiceId";
            changedCommandText.Parameters.AddWithValue("@invoiceId", reassignedInvoiceId); // $ Alert

            SqlCommand replacedCommand = new SqlCommand("SELECT 1", connection);
            replacedCommand = new SqlCommand("SELECT * FROM invoices WHERE id = @invoiceId", connection);
            replacedCommand.Parameters.AddWithValue("@invoiceId", reassignedInvoiceId); // $ Alert

            string batchInvoiceId = page.Request.Params["batchInvoiceId"]; // $ Source
            SqlCommand batch = new SqlCommand(
                "INSERT INTO audit VALUES (0); DELETE FROM invoices WHERE id=@invoiceId; INSERT INTO audit VALUES (@invoiceId)",
                connection
            );
            batch.Parameters.AddWithValue("@invoiceId", batchInvoiceId); // $ Alert

            string aliasInvoiceId = page.Request.Params["aliasInvoiceId"]; // $ Source
            SqlCommand aliasedCommand = new SqlCommand("SELECT 1", connection);
            SqlCommand commandAlias = aliasedCommand;
            commandAlias.CommandText = "SELECT * FROM invoices WHERE id = @invoiceId";
            aliasedCommand.Parameters.AddWithValue("@invoiceId", aliasInvoiceId); // $ Alert

            string noSemicolonInvoiceId = page.Request.Params["noSemicolonInvoiceId"]; // $ Source
            SqlCommand noSemicolonBatch = new SqlCommand(
                "INSERT INTO audit (id) VALUES (0) DELETE FROM invoices WHERE id=@invoiceId INSERT INTO audit (id) VALUES (@invoiceId)",
                connection
            );
            noSemicolonBatch.Parameters.AddWithValue("@invoiceId", noSemicolonInvoiceId); // $ Alert

            string commentedInvoiceId = page.Request.Params["commentedInvoiceId"]; // $ Source
            SqlCommand commentedInsert = new SqlCommand(
                "INSERT INTO audit (id) /* VALUES (0) */ SELECT @invoiceId",
                connection
            );
            commentedInsert.Parameters.AddWithValue("@invoiceId", commentedInvoiceId); // $ Alert

            string rangeInvoiceId = page.Request.Params["rangeInvoiceId"]; // $ Source
            SqlCommand rangeCommand = new SqlCommand("SELECT * FROM invoices WHERE id = @id", connection);
            rangeCommand.Parameters.AddRange(new[] { new SqlParameter("@id", int.Parse(rangeInvoiceId)) }); // $ Alert

            string returnedInvoiceId = page.Request.Params["returnedInvoiceId"]; // $ Source
            SqlCommand returnedCommand = new SqlCommand("SELECT * FROM invoices WHERE id = @id", connection);
            SqlParameter returnedParameter = returnedCommand.Parameters.Add("@id", SqlDbType.Int);
            SqlParameter parameterAlias = returnedParameter;
            parameterAlias.Value = int.Parse(returnedInvoiceId); // $ Alert

            string returnedWithValueInvoiceId = page.Request.Params["returnedWithValueInvoiceId"]; // $ Source
            SqlCommand returnedWithValueCommand = new SqlCommand("SELECT * FROM invoices WHERE id = @id", connection);
            SqlParameter returnedWithValue =
                returnedWithValueCommand.Parameters.AddWithValue("@id", "unused");
            SqlParameter returnedWithValueAlias = returnedWithValue;
            returnedWithValueAlias.Value = int.Parse(returnedWithValueInvoiceId); // $ Alert

            string initializedInvoiceId = page.Request.Params["initializedInvoiceId"]; // $ Source
            SqlCommand initializedCommand = new SqlCommand("SELECT * FROM invoices WHERE id = @id", connection);
            initializedCommand.Parameters.Add(
                new SqlParameter("@id", SqlDbType.Int, 0) { Value = int.Parse(initializedInvoiceId) }
            ); // $ Alert

            string compoundInvoiceId = page.Request.Params["compoundInvoiceId"]; // $ Source
            SqlCommand compoundCommand = new SqlCommand("SELECT 1", connection);
            compoundCommand.CommandText += " WHERE id = @invoiceId";
            compoundCommand.Parameters.AddWithValue("@invoiceId", compoundInvoiceId); // $ Alert

            string aliasedParameterId = page.Request.Params["aliasedParameterId"]; // $ Source
            SqlCommand aliasedParameterCommand = new SqlCommand(
                "SELECT * FROM invoices WHERE id = @id",
                connection
            );
            SqlParameter originalParameter = new SqlParameter("@id", SqlDbType.Int, 0);
            SqlParameter attachedAlias = originalParameter;
            aliasedParameterCommand.Parameters.Add(attachedAlias);
            originalParameter.Value = int.Parse(aliasedParameterId); // $ Alert

            string aliasedRangeId = page.Request.Params["aliasedRangeId"]; // $ Source
            SqlParameter rangeParameter = new SqlParameter("@id", int.Parse(aliasedRangeId)); // $ Alert
            SqlParameter rangeParameterAlias = rangeParameter;
            SqlCommand aliasedRangeCommand = new SqlCommand(
                "SELECT * FROM invoices WHERE id = @id",
                connection
            );
            aliasedRangeCommand.Parameters.AddRange(new[] { rangeParameterAlias });

            string providerInvoiceId = page.Request.Params["providerInvoiceId"]; // $ Source
            Npgsql.NpgsqlCommand providerCommand = new Npgsql.NpgsqlCommand(
                "SELECT * FROM invoices WHERE id = @id"
            );
            SqlParameter providerParameter = new SqlParameter(
                "@id",
                int.Parse(providerInvoiceId)
            ); // $ Alert
            providerCommand.Parameters.Add(providerParameter);
            providerCommand.ExecuteNonQuery();

            string localInsertId = page.Request.Params["localInsertId"]; // $ Source
            string localInsertSql = "INSERT INTO audit (id) VALUES (" + int.Parse(localInsertId) + ")";
            new SqlCommand(localInsertSql, connection).ExecuteNonQuery();

            string reassignedSqlId = page.Request.Params["reassignedSqlId"]; // $ Source
            string reassignedSql = "INSERT INTO audit (id) VALUES (" + int.Parse(reassignedSqlId) + ")";
            reassignedSql = "SELECT * FROM invoices WHERE id = " + int.Parse(reassignedSqlId);
            new SqlCommand(reassignedSql, connection).ExecuteNonQuery(); // $ Alert
        }
    }
}
