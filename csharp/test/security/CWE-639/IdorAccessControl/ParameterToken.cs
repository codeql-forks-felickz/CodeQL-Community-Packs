using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

namespace Api
{
    public class ParameterTokenController : Controller
    {
        [HttpGet("unused-prefix/{id}")]
        public IActionResult BindUnusedParameter(int id) // $ Source
        {
            SqlCommand command = new SqlCommand(
                "SELECT * FROM users WHERE ID = @id2",
                new SqlConnection()
            );
            command.Parameters.AddWithValue("@id", id);
            command.Parameters.AddWithValue("@id2", 1);
            command.ExecuteNonQuery();
            return Ok(null);
        }
    }
}
