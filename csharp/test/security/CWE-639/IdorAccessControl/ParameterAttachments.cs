using System.Data;
using System.Data.SqlClient;
using System.Web;

namespace Shop
{
    public class ParameterAttachment
    {
        public void CheckAssignments(HttpRequest request, SqlConnection connection)
        {
            string reassignedAfterAttach = request.Params["afterAttachId"]; // $ Source
            SqlCommand attachedCommand = new SqlCommand(
                "SELECT * FROM invoices WHERE id = @id",
                connection
            );
            SqlParameter attachedParameter = new SqlParameter("@id", SqlDbType.Int, 0);
            attachedCommand.Parameters.Add(attachedParameter);
            attachedParameter = new SqlParameter("@id", int.Parse(reassignedAfterAttach));
            attachedCommand.ExecuteNonQuery();

            string reassignedBeforeAttach = request.Params["beforeAttachId"]; // $ Source
            SqlCommand replacedCommand = new SqlCommand(
                "SELECT * FROM invoices WHERE id = @id",
                connection
            );
            SqlParameter replacedParameter = new SqlParameter(
                "@id",
                int.Parse(reassignedBeforeAttach)
            );
            replacedParameter = new SqlParameter("@id", 1);
            replacedCommand.Parameters.Add(replacedParameter);
            replacedCommand.ExecuteNonQuery();
        }

        public void CheckConditionalAssignment(HttpRequest request, SqlConnection connection, bool reset)
        {
            string requestedId = request.Params["invoiceId"]; // $ Source
            SqlCommand command = new SqlCommand("SELECT * FROM invoices WHERE id = @id", connection);
            SqlParameter parameter = new SqlParameter("@id", int.Parse(requestedId)); // $ Alert
            if (reset)
                parameter = new SqlParameter("@id", 1);
            command.Parameters.Add(parameter);
            command.ExecuteNonQuery();
        }
    }
}
