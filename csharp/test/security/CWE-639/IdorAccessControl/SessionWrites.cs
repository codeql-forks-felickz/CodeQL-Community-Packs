using System.Data.SqlClient;
using System.Web;
using System.Web.UI;

namespace Shop
{
    public class SessionWrites : Page
    {
        public void StoreRequestValue()
        {
            Session["userId"] = Request.Cookies["userId"].Value;
            SqlCommand command = new SqlCommand(
                "SELECT * FROM users WHERE id = @id",
                new SqlConnection()
            );
            command.Parameters.AddWithValue("@id", Request.Params["id"]); // $ Source $ Alert
            command.ExecuteNonQuery();
        }
    }
}
