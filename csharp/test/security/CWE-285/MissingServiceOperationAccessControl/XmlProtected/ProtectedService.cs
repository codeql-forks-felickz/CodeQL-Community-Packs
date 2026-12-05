using System;
using System.ServiceModel;

namespace QueryTest
{
    [ServiceContract]
    public class ProtectedService
    {
        [OperationContract]
        public void UpdateRecord(int id) { Console.WriteLine(id); } // $ Alert
    }
}
