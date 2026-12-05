using System;
using System.ServiceModel;

namespace QueryTest
{
    [ServiceContract]
    public class CompatibilityProtectedService
    {
        [OperationContract]
        public void UpdateRecord(int id) { Console.WriteLine(id); }
    }
}
