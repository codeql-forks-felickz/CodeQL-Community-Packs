using System.Web.Http;

public class Setup
{
    public void Configure() => GlobalConfiguration.Configure(RegisterFilters);

    private static void RegisterFilters(HttpConfiguration configuration)
    {
        configuration.Filters.Add(new AuthorizeAttribute());
    }
}

public class ItemsController : ApiController
{
    public object PostItem() => new object();

    [AllowAnonymous]
    public object PostPreview(int id) => new object(); // $ Alert[cs/web/missing-authentication-state-changing-action]
}
