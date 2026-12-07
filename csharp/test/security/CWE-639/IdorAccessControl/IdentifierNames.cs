using System.Linq;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Api
{
    public static class RoleNames
    {
        public const string Administrator = "Administrator";
    }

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

        [HttpGet("{userid}")]
        public IActionResult GetByLowercaseUserId(int userid) // $ Source
        {
            return Ok(_context.Users.Find(userid)); // $ Alert
        }

        [HttpGet("{accountnumber}")]
        public IActionResult GetByAccountNumber(int accountnumber) // $ Source
        {
            return Ok(_context.Users.Find(accountnumber)); // $ Alert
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

        [HttpGet("projection-object/{id}")]
        public IActionResult ProjectMatch(int id) // $ Source
        {
            return Ok(_context.Users.Select(user => new { Match = user.ID == id }).ToList());
        }

        [HttpGet("conditional/{id}")]
        public IActionResult ProjectEmail(int id) // $ Source
        {
            return Ok(_context.Users.Select(user => user.ID == id ? user.email : null).ToList()); // $ Alert
        }

        [HttpGet("in-memory/{id}")]
        public IActionResult FindInMemory(int id) // $ Source
        {
            return Ok(new[] { 1, 2, 3 }.AsQueryable().FirstOrDefault(number => number == id));
        }

        [Authorize(Roles = RoleNames.Administrator)]
        [HttpGet("constant-role/{id}")]
        public IActionResult GetForAdministrator(int id) // $ Source
        {
            return Ok(_context.Users.Find(id));
        }

        [Authorize(Policy = "AdministratorOnly")]
        [HttpGet("administrator-policy/{id}")]
        public IActionResult GetForAdministratorPolicy(int id) // $ Source
        {
            return Ok(_context.Users.Find(id));
        }

        [Authorize(Roles = "Administrator,Customer")]
        [HttpGet("mixed-roles/{id}")]
        public IActionResult GetForMixedRoles(int id) // $ Source
        {
            return Ok(_context.Users.Find(id)); // $ Alert
        }
    }

    [Authorize(Roles = "Administrator")]
    public class AnonymousActionController : Controller
    {
        private readonly DataContext _context;

        public AnonymousActionController(DataContext context)
        {
            _context = context;
        }

        [AllowAnonymous]
        [HttpGet("{id}")]
        public IActionResult Get(int id) // $ Source
        {
            return Ok(_context.Users.Find(id)); // $ Alert
        }
    }

    public class SessionScopedController : Controller
    {
        private readonly DataContext _context;

        public SessionScopedController(DataContext context)
        {
            _context = context;
        }

        [HttpGet("{id}")]
        public IActionResult GetOwned(int id, Microsoft.AspNetCore.Http.ISession session) // $ Source
        {
            int sessionUserId = Microsoft.AspNetCore.Http.SessionExtensions.GetInt32(session, "UserId");
            return Ok(_context.Users.Where(user => user.ID == sessionUserId)
                .SingleOrDefault(user => user.ID == id));
        }
    }
}
