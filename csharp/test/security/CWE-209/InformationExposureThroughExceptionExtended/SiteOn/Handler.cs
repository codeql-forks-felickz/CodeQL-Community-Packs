using System;
using System.Web.UI;

public class ProtectedPage : Page
{
    public void Run()
    {
        throw new Exception(Environment.UserName);
    }
}
