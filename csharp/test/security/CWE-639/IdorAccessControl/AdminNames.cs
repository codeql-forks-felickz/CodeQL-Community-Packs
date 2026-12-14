using Microsoft.AspNetCore.Mvc;

namespace Api
{
    public class NameSegmentsController : Controller
    {
        private readonly DataContext _context;

        [HttpGet("minutes/{id}")]
        public IActionResult ReadMinutes(int id) // $ Source
        {
            return Ok(_context.Users.Find(id)); // $ Alert
        }

        [HttpGet("minimum/{id}")]
        public IActionResult LoadMinimumOrder(int id) // $ Source
        {
            return Ok(_context.Users.Find(id)); // $ Alert
        }

        [HttpGet("admin/{id}")]
        public IActionResult ReadAdminRecord(int id) // $ Source
        {
            return Ok(_context.Users.Find(id));
        }

        [HttpGet("administer/{id}")]
        public IActionResult AdministerRecord(int id) // $ Source
        {
            return Ok(_context.Users.Find(id)); // $ Alert
        }

        [HttpGet("snake/{id}")]
        public IActionResult read_admin_record(int id) // $ Source
        {
            return Ok(_context.Users.Find(id));
        }

        [HttpGet("camel/{id}")]
        public IActionResult adminRecord(int id) // $ Source
        {
            return Ok(_context.Users.Find(id));
        }
    }

    public class ReadMinutesController : Controller
    {
        private readonly DataContext _context;

        [HttpGet("{id}")]
        public IActionResult Get(int id) // $ Source
        {
            return Ok(_context.Users.Find(id)); // $ Alert
        }
    }

    public class AdminRecordsController : Controller
    {
        private readonly DataContext _context;

        [HttpGet("{id}")]
        public IActionResult Get(int id) // $ Source
        {
            return Ok(_context.Users.Find(id));
        }
    }

    public class LoadMinimumOrderController : Controller
    {
        private readonly DataContext _context;

        [HttpGet("{id}")]
        public IActionResult Get(int id) // $ Source
        {
            return Ok(_context.Users.Find(id)); // $ Alert
        }
    }
}
