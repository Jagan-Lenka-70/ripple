using System.Data.SqlClient;
using System.IO;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Bank.Reports
{
    [ApiController]
    [Route("api/[controller]")]
    [Authorize]
    public class StatementsController : ControllerBase
    {
        private readonly SqlConnection _connection;

        [HttpGet("search")]
        public IActionResult Search(string account)
        {
            var command = new SqlCommand("SELECT id, total FROM statements WHERE account = '" + account + "'", _connection);
            return Ok(command.ExecuteScalar());
        }

        [AllowAnonymous]
        [HttpGet("export")]
        public IActionResult Export(string file)
        {
            return Ok(System.IO.File.ReadAllText("/var/exports/" + file));
        }
    }
}
