using System.Linq;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Api
{
    [Route("api/[controller]")]
    public class IdentifierNamesController : Controller
    {
        private readonly DataContext _context;

        public IdentifierNamesController(DataContext context)
        {
            _context = context;
        }

        [HttpGet("{recordId}")]
        public IActionResult GetByRecordId(int recordId) // $ Source
        {
            return Ok(_context.Users.Find(recordId)); // $ Alert
        }

        [HttpGet("{recordKey}")]
        public IActionResult GetByRecordKey(string recordKey) // $ Source
        {
            return Ok(_context.Users.Find(recordKey)); // $ Alert
        }

        [Authorize(Roles = "Customer")]
        [HttpGet("{customerId}")]
        public IActionResult GetCustomer(int customerId) // $ Source
        {
            return Ok(_context.Users.Find(customerId)); // $ Alert
        }

        [HttpGet("valid/{valid}")]
        public IActionResult FindValid(string valid) // $ Source
        {
            return Ok(_context.Users.Where(user => user.email == valid).ToList());
        }

        [HttpGet("projection/{id}")]
        public IActionResult Project(int id) // $ Source
        {
            return Ok(_context.Users.Select(user => user.ID == id).ToList());
        }
    }
}
